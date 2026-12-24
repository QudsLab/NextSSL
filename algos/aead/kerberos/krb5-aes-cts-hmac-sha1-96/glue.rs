//! Adapter: Kerberos 5 encryption types aes128-cts-hmac-sha1-96 and aes256-cts-hmac-sha1-96 (RFC 3962) (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(16, 32);
const NONCE: Len = Len::fixed(16);
const AAD: Len = Len::fixed(4);
const TAG: usize = 28;
const DATA: Len = Len::range(0, 16777216);

use aes::cipher::{consts::U16, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use subtle::ConstantTimeEq;

type Block = [u8; 16];

/// CBC with ciphertext stealing (CS3: the last two blocks are always swapped) and a zero IV; one block is plain CBC.
fn cts_encrypt<C: BlockCipherEncrypt<BlockSize = U16>>(c: &C, d: &[u8], out: &mut [u8]) {
    let n = d.len().div_ceil(16);
    let mut prev = [0u8; 16];
    let mut blocks = Vec::with_capacity(n);
    for p in d.chunks(16) {
        for (x, y) in prev.iter_mut().zip(p) {
            *x ^= y;
        }
        let mut b = prev.into();
        c.encrypt_block(&mut b);
        prev = b.into();
        blocks.push(prev);
    }
    if n > 1 {
        blocks.swap(n - 1, n - 2);
    }
    for (o, b) in out.chunks_mut(16).zip(&blocks) {
        o.copy_from_slice(&b[..o.len()]);
    }
}

fn cts_decrypt<C: BlockCipherDecrypt<BlockSize = U16>>(c: &C, d: &[u8]) -> Zeroizing<Vec<u8>> {
    let dec = |b: &Block| -> Block {
        let mut x = (*b).into();
        c.decrypt_block(&mut x);
        x.into()
    };
    let mut blocks: Vec<Block> = d
        .chunks(16)
        .map(|p| {
            let mut b = [0u8; 16];
            b[..p.len()].copy_from_slice(p);
            b
        })
        .collect();
    let n = blocks.len();
    if n > 1 {
        let short = d.len() - 16 * (n - 1);
        let x = dec(&blocks[n - 2]);
        blocks[n - 1][short..].copy_from_slice(&x[short..]);
        blocks.swap(n - 1, n - 2);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(16 * n));
    let mut prev = [0u8; 16];
    for b in &blocks {
        out.extend(dec(b).iter().zip(&prev).map(|(x, y)| x ^ y));
        prev = *b;
    }
    out.truncate(d.len());
    out
}

fn usage(aad: &[u8], kind: u8) -> [u8; 5] {
    [aad[0], aad[1], aad[2], aad[3], kind]
}

/// n-fold (RFC 3961 section 5.1) to 16 bytes.
fn nfold(s: &[u8]) -> [u8; 16] {
    let bits = 8 * s.len();
    let total = {
        let (mut a, mut b) = (s.len(), 16);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        s.len() / a * 16
    };
    let bit = |i: usize| (s[i / 8] >> (7 - i % 8)) & 1;
    let mut sum = [0u32; 16];
    for i in 0..total {
        // byte i of the copies, each rotated 13 bits further to the right
        let rot = 13 * (i / s.len()) % bits;
        let v = (0..8).fold(0u32, |v, j| {
            v << 1 | u32::from(bit((8 * (i % s.len()) + j + bits - rot) % bits))
        });
        sum[i % 16] += v;
    }
    // ones' complement carries
    let mut carry = 0;
    loop {
        for x in sum.iter_mut().rev() {
            *x += carry;
            carry = *x >> 8;
            *x &= 255;
        }
        if carry == 0 {
            return sum.map(|x| x as u8);
        }
    }
}

fn derive<C: KeyInit + BlockCipherEncrypt<BlockSize = U16>>(
    key: &[u8],
    constant: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let c = C::new_from_slice(key).map_err(|_| Error::Backend("AES key"))?;
    let mut b = nfold(constant);
    let mut out = Zeroizing::new(Vec::new());
    while out.len() < key.len() {
        let mut x = b.into();
        c.encrypt_block(&mut x);
        b = x.into();
        out.extend_from_slice(&b);
    }
    Ok(out)
}

fn crypt<C>(
    op: u8,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()>
where
    C: KeyInit + BlockCipherEncrypt<BlockSize = U16> + BlockCipherDecrypt,
{
    let c = C::new_from_slice(&derive::<C>(key, &usage(aad, 0xaa))?)
        .map_err(|_| Error::Backend("AES key"))?;
    let ki = derive::<C>(key, &usage(aad, 0x55))?;
    let mac = |d: &[u8]| -> Result<[u8; 20]> {
        let mut m = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(&ki)
            .map_err(|_| Error::Backend("hmac key"))?;
        m.update(d);
        Ok(m.finalize().into_bytes().into())
    };
    if op == 0 {
        let p = Zeroizing::new([nonce, input].concat());
        let (c_out, t) = out.split_at_mut(p.len());
        cts_encrypt(&c, &p, c_out);
        t.copy_from_slice(&mac(&p)?[..12]);
    } else {
        let (ct, t) = input.split_at(input.len() - 12);
        let d = cts_decrypt(&c, ct);
        if !bool::from(mac(&d)?[..12].ct_eq(t)) {
            return Err(Error::AuthenticationFailed);
        }
        if !bool::from(d[..16].ct_eq(nonce)) {
            return Err(Error::AuthenticationFailed);
        }
        out.copy_from_slice(&d[16..]);
    }
    Ok(())
}

/// Ke = DK(key, usage | AA), Ki = DK(key, usage | 55); output CTS(Ke, confounder | text) | HMAC-SHA-1-96(Ki, confounder | text).
fn run(op: u8, key: &[u8], nonce: &[u8], aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    match key.len() {
        16 => crypt::<aes::Aes128>(op, key, nonce, aad, input, out),
        32 => crypt::<aes::Aes256>(op, key, nonce, aad, input, out),
        n => Err(Error::InvalidLength {
            what: "key",
            got: n,
            min: 16,
            max: 32,
        }),
    }
}

struct Impl;

impl Aead for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        AAD.check("aad", aad.len())?;
        DATA.check("data", pt.len())?;
        let mut out = vec![0u8; pt.len() + TAG];
        run(0, key.as_bytes(), nonce, aad, pt, &mut out)?;
        Ok(out)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        AAD.check("aad", aad.len())?;
        let n = ct
            .len()
            .checked_sub(TAG)
            .ok_or(Error::AuthenticationFailed)?;
        DATA.check("data", n)?;
        let mut out = Zeroizing::new(vec![0u8; n]);
        run(1, key.as_bytes(), nonce, aad, ct, &mut out)?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::fixed(b.len())).unwrap()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 22);
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["nonce_hex"].as_str().unwrap());
            let a = unhex(v["aad_hex"].as_str().unwrap());
            let m = unhex(v["pt_hex"].as_str().unwrap());
            let want = unhex(v["ct_hex"].as_str().unwrap());
            let g = c.seal(&key(&k), &n, &a, &m).unwrap();
            assert_eq!(
                &c.open(&key(&k), &n, &a, &want).unwrap()[..],
                &m[..],
                "{} open",
                v["id"]
            );
            let mut bad = want.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(c.open(&key(&k), &n, &a, &bad).is_err());
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
