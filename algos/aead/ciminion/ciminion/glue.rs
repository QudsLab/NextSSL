//! Adapter: Ciminion over GF(2^128) (Dobraunig, Grassi, Guinet, Kuijsters, EUROCRYPT 2021) (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(32);
const NONCE: Len = Len::fixed(16);
const AAD: Len = Len::fixed(0);
const TAG: usize = 16;
const DATA: Len = Len::range(0, 16777216);

use shake::digest::{ExtendableOutput, Update, XofReader};
use subtle::ConstantTimeEq;

/// Product in GF(2)[X] / (X^128 + X^7 + X^2 + X + 1); bit i of the integer is the coefficient of X^i.
fn mul(a: u128, b: u128) -> u128 {
    let (mut r, mut a) = (0u128, a);
    for i in 0..128 {
        r ^= a & 0u128.wrapping_sub((b >> i) & 1);
        a = (a << 1) ^ ((a >> 127) * 0x87);
    }
    r
}

/// iterated_transformation.ipp
fn perm(s: &mut [u128; 3], rc: &[u128]) {
    for r in rc.chunks_exact(4) {
        let [a, b, c] = *s;
        let c = c ^ mul(a, b);
        *s = [c ^ r[2], a ^ mul(r[3], b ^ c) ^ r[0], b ^ c ^ r[1]];
    }
}

fn le(b: &[u8]) -> u128 {
    b.iter().rev().fold(0, |v, x| v << 8 | u128::from(*x))
}

/// Port of main.cpp and farfalle_like.ipp (134 rounds for p_N, the last 10 for p_R; the constants are SHAKE256 of the text form
/// of the field). Key = MK0 || MK1, nonce = one element, data = pairs of elements; the scheme has no associated data.
fn run(op: u8, key: &[u8], nonce: &[u8], aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    if !aad.is_empty() {
        return Err(Error::InvalidInput("Ciminion has no associated data"));
    }
    let data = if op == 0 {
        input
    } else {
        &input[..input.len() - 16]
    };
    if data.len() % 32 != 0 {
        return Err(Error::InvalidInput(
            "the data must be whole pairs of 16-byte field elements",
        ));
    }
    let mut h = shake::Shake256::default();
    h.update(b"GF(2)[X]/100000000000000000000000000000087");
    let mut seed = vec![0u8; 134 * 4 * 16];
    h.finalize_xof().read(&mut seed);
    let rc: Vec<u128> = seed.chunks_exact(16).map(le).collect();
    let rc_r = &rc[rc.len() - 40..];
    let mut ks = [1, le(&key[..16]), le(&key[16..])];
    let mut next = || {
        perm(&mut ks, &rc);
        ks[0]
    };
    let (k0, k1, k2) = (next(), next(), next());
    let mut upper = [le(nonce), k1, k2];
    perm(&mut upper, &rc);
    let mut low = upper;
    let mut acc = 0;
    let mut res = Vec::with_capacity(data.len());
    for pair in data.chunks_exact(32) {
        low[1] ^= next();
        low[0] ^= next();
        low = [low[2] ^ mul(low[0], low[1]), low[0], low[1]];
        let mut o = low;
        perm(&mut o, rc_r);
        for (x, z) in pair.chunks_exact(16).zip(o) {
            let v = le(x) ^ z;
            res.extend_from_slice(&v.to_le_bytes());
            acc = mul(acc ^ if op == 0 { v } else { le(x) }, k0);
        }
    }
    perm(&mut upper, rc_r);
    let tag = (upper[0] ^ acc).to_le_bytes();
    if op == 0 {
        out[..res.len()].copy_from_slice(&res);
        out[res.len()..].copy_from_slice(&tag);
    } else {
        if !bool::from(tag.ct_eq(&input[data.len()..])) {
            return Err(Error::AuthenticationFailed);
        }
        out.copy_from_slice(&res);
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
        assert!(vectors.len() >= 12);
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
