//! Adapter: Rocca (Sakamoto, Liu, Nakano, Kiyomoto, Isobe) (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::fixed(16);
const AAD: Len = Len::range(0, 16777216);
const TAG: usize = 16;
const DATA: Len = Len::range(0, 16777216);

use aes::{hazmat::cipher_round, Block};

const Z0: [u8; 16] = [
    0xcd, 0x65, 0xef, 0x23, 0x91, 0x44, 0x37, 0x71, 0x22, 0xae, 0x28, 0xd7, 0x98, 0x2f, 0x8a, 0x42,
];
const Z1: [u8; 16] = [
    0xbc, 0xdb, 0x89, 0x81, 0xa5, 0xdb, 0xb5, 0xe9, 0x2f, 0x3b, 0x4d, 0xec, 0xcf, 0xfb, 0xc0, 0xb5,
];

fn xor(a: &Block, b: &Block) -> Block {
    let mut r = *a;
    r.iter_mut().zip(b).for_each(|(x, y)| *x ^= y);
    r
}

/// One AES round: SubBytes, ShiftRows, MixColumns, then XOR of `k`.
fn round(a: &Block, k: &Block) -> Block {
    let mut r = *a;
    cipher_round(&mut r, k);
    r
}

struct State([Block; 8]);

impl State {
    fn update(&mut self, x0: &Block, x1: &Block) {
        let s = &self.0;
        self.0 = [
            xor(&s[7], x0),
            round(&s[0], &s[7]),
            xor(&s[1], &s[6]),
            round(&s[2], &s[1]),
            xor(&s[3], x1),
            round(&s[4], &s[3]),
            round(&s[5], &s[4]),
            xor(&s[0], &s[6]),
        ];
    }

    fn keystream(&self) -> [Block; 2] {
        let s = &self.0;
        [round(&s[1], &s[5]), round(&xor(&s[0], &s[4]), &s[2])]
    }
}

/// A chunk of at most 32 bytes as two blocks, zero padded.
fn load(d: &[u8]) -> [Block; 2] {
    let mut b = [Block::default(); 2];
    for (x, y) in b.iter_mut().flat_map(|b| b.iter_mut()).zip(d) {
        *x = *y;
    }
    b
}

/// Port of rocca_seal and rocca_open.
fn run(op: u8, key: &[u8], nonce: &[u8], aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let len = if op == 0 {
        input.len()
    } else {
        input.len() - TAG
    };
    let [k0, k1] = load(key);
    let [n, _] = load(nonce);
    let (z0, z1, zero) = (Block::from(Z0), Block::from(Z1), Block::default());
    let mut s = State([k1, n, z0, z1, xor(&n, &k1), zero, k0, zero]);
    for _ in 0..20 {
        s.update(&z0, &z1);
    }
    for a in aad.chunks(32) {
        let [a0, a1] = load(a);
        s.update(&a0, &a1);
    }
    for (o, i) in out[..len].chunks_mut(32).zip(input[..len].chunks(32)) {
        let ks = s.keystream();
        for ((o, i), k) in o.iter_mut().zip(i).zip(ks.iter().flat_map(|b| b.iter())) {
            *o = i ^ k;
        }
        let [m0, m1] = load(if op == 0 { i } else { o });
        s.update(&m0, &m1);
    }
    let bits = |n: usize| Block::from((n as u128 * 8).to_le_bytes());
    for _ in 0..20 {
        s.update(&bits(aad.len()), &bits(len));
    }
    let tag = s.0.iter().fold(zero, |t, b| xor(&t, b));
    if op == 0 {
        out[len..].copy_from_slice(&tag);
    } else if tag
        .iter()
        .zip(&input[len..])
        .fold(0, |v, (a, b)| v | (a ^ b))
        != 0
    {
        out.fill(0);
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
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
        assert!(vectors.len() >= 16);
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
