//! Adapter: Kerberos 5 encryption types camellia128-cts-cmac and camellia256-cts-cmac (RFC 6803) (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(16, 32);
const NONCE: Len = Len::fixed(16);
const AAD: Len = Len::fixed(4);
const TAG: usize = 32;
const DATA: Len = Len::range(0, 16777216);

use camellia::cipher::{consts::U16, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use cmac::{Cmac, Mac};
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

fn mac<M: Mac<OutputSize = U16> + KeyInit>(key: &[u8], parts: &[&[u8]]) -> Result<Block> {
    let mut m = <M as KeyInit>::new_from_slice(key).map_err(|_| Error::Backend("cmac key"))?;
    for p in parts {
        m.update(p);
    }
    Ok(m.finalize().into_bytes().into())
}

/// KDF-FEEDBACK-CMAC (RFC 6803 section 3) to the length of the key.
fn derive<M: Mac<OutputSize = U16> + KeyInit>(
    key: &[u8],
    constant: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    let mut i = 0u32;
    while out.len() < key.len() {
        let zero = [0u8; 16];
        let prev = if i == 0 {
            &zero[..]
        } else {
            &out[out.len() - 16..]
        };
        i += 1;
        let b = mac::<M>(
            key,
            &[
                prev,
                &i.to_be_bytes(),
                constant,
                &[0],
                &(8 * key.len() as u32).to_be_bytes(),
            ],
        )?;
        out.extend_from_slice(&b);
    }
    Ok(out)
}

fn crypt<C, M>(
    op: u8,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()>
where
    C: KeyInit + BlockCipherEncrypt<BlockSize = U16> + BlockCipherDecrypt,
    M: Mac<OutputSize = U16> + KeyInit,
{
    let c = C::new_from_slice(&derive::<M>(key, &usage(aad, 0xaa))?)
        .map_err(|_| Error::Backend("Camellia key"))?;
    let ki = derive::<M>(key, &usage(aad, 0x55))?;
    if op == 0 {
        let p = Zeroizing::new([nonce, input].concat());
        let (ct, t) = out.split_at_mut(p.len());
        cts_encrypt(&c, &p, ct);
        t.copy_from_slice(&mac::<M>(&ki, &[&p])?);
    } else {
        let (ct, t) = input.split_at(input.len() - 16);
        let d = cts_decrypt(&c, ct);
        if !bool::from(mac::<M>(&ki, &[&d])?[..].ct_eq(t)) {
            return Err(Error::AuthenticationFailed);
        }
        if !bool::from(d[..16].ct_eq(nonce)) {
            return Err(Error::AuthenticationFailed);
        }
        out.copy_from_slice(&d[16..]);
    }
    Ok(())
}

/// Output: CTS(Ke, confounder | text) | CMAC(Ki, confounder | text).
fn run(op: u8, key: &[u8], nonce: &[u8], aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    match key.len() {
        16 => crypt::<camellia::Camellia128, Cmac<camellia::Camellia128>>(
            op, key, nonce, aad, input, out,
        ),
        32 => crypt::<camellia::Camellia256, Cmac<camellia::Camellia256>>(
            op, key, nonce, aad, input, out,
        ),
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
