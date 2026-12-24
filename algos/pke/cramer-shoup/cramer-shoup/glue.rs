//! Cramer-Shoup encryption (CRYPTO 1998) in the 2048-bit MODP group 14 with SHA-256. The scheme steps follow
//! bcgit/bc-java, CramerShoupCoreEngine; the big-number or group arithmetic is the crate named in algo.toml. The
//! message is encoded with a 1 byte in front. Not constant time.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use num_bigint_dig::BigUint;
use sha2::{Digest, Sha256};

const PK_LEN: Len = Len::fixed(1280);
const SK_LEN: Len = Len::fixed(1280);
const CT_LEN: Len = Len::fixed(1024);
const OUT_LEN: Len = Len::range(0, 254);
const CTX_LEN: Len = Len::range(0, 65535);
const W: usize = 256;

/// The 2048-bit MODP group of RFC 3526 (group 14): p = 2 q + 1; squares generate the subgroup of prime order q.
const P: [u8; 256] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D, 0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05,
    0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB,
    0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D, 0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04,
    0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2, 0xEC, 0x07, 0xA2, 0x8F,
    0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9, 0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18,
    0x39, 0x95, 0x49, 0x7C, 0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAC, 0xAA, 0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

fn group() -> (BigUint, BigUint) {
    let p = BigUint::from_bytes_be(&P);
    let q = &p >> 1;
    (p, q)
}

/// The hash of the first three ciphertext parts (signed big-endian numbers, as Java's `toByteArray`) and the label.
fn alpha(u1: &BigUint, u2: &BigUint, e: &BigUint, label: &[u8]) -> BigUint {
    let mut h = Sha256::new();
    for x in [u1, u2, e] {
        if x.bits() % 8 == 0 {
            h.update([0u8]);
        }
        if x.bits() != 0 {
            h.update(x.to_bytes_be());
        }
    }
    h.update(label);
    BigUint::from_bytes_be(&h.finalize())
}

/// A uniform number in `1..m`, by rejection.
fn below(rng: &mut dyn EntropySource, m: &BigUint) -> Result<BigUint> {
    let bits = m.bits();
    let mut b = Zeroizing::new(vec![0u8; bits.div_ceil(8)]);
    for _ in 0..1000 {
        rng.fill(&mut b)?;
        if bits % 8 != 0 {
            b[0] &= (1 << (bits % 8)) - 1;
        }
        let v = BigUint::from_bytes_be(&b);
        if v.bits() != 0 && &v < m {
            return Ok(v);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable number",
    ))
}
/// Big-endian numbers of `w` bytes each, concatenated.
fn join(v: &[&BigUint], w: usize) -> Zeroizing<Vec<u8>> {
    let mut o = Zeroizing::new(Vec::with_capacity(v.len() * w));
    for x in v {
        let b = Zeroizing::new(x.to_bytes_be());
        let end = o.len() + w - b.len();
        o.resize(end, 0);
        o.extend_from_slice(&b);
    }
    o
}
/// Inverse of `join`: exactly `n` numbers of `w` bytes.
fn nums(what: &'static str, b: &[u8], w: usize, n: usize) -> Result<Vec<BigUint>> {
    Len::fixed(n * w).check(what, b.len())?;
    Ok(b.chunks(w).map(BigUint::from_bytes_be).collect())
}
/// The message as a number: a 1 byte in front keeps leading zeros and the length.
fn pad(m: &[u8]) -> BigUint {
    let mut b = Zeroizing::new(vec![1u8]);
    b.extend_from_slice(m);
    BigUint::from_bytes_be(&b)
}
/// Inverse of `pad`.
fn unpad(m: &BigUint) -> Result<Zeroizing<Vec<u8>>> {
    let b = Zeroizing::new(m.to_bytes_be());
    match b.split_first() {
        Some((1, m)) => Ok(Zeroizing::new(m.to_vec())),
        _ => Err(Error::AuthenticationFailed),
    }
}

struct S;

impl Pke for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(PK_LEN),
            sk: Some(SK_LEN),
            ct: Some(CT_LEN),
            out: Some(OUT_LEN),
            ctx: Some(CTX_LEN),
            ..Sizes::NONE
        }
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let (p, q) = group();
        let g1 = BigUint::from(4u8);
        // g2: a random square, so nobody knows its logarithm
        let g2 = below(rng, &p)?.modpow(&BigUint::from(2u8), &p);
        let s = (0..5).map(|_| below(rng, &q)).collect::<Result<Vec<_>>>()?;
        let c = g1.modpow(&s[0], &p) * g2.modpow(&s[1], &p) % &p;
        let d = g1.modpow(&s[2], &p) * g2.modpow(&s[3], &p) % &p;
        let h = g1.modpow(&s[4], &p);
        let pk = join(&[&g1, &g2, &c, &d, &h], W);
        let sk = join(&[&s[0], &s[1], &s[2], &s[3], &s[4]], W);
        Ok((
            PublicKey::from_bytes(&pk, PK_LEN)?,
            PrivateKey::from_bytes(&sk, SK_LEN)?,
        ))
    }

    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        PK_LEN.check("pk", pk.len())?;
        OUT_LEN.check("plaintext", pt.len())?;
        CTX_LEN.check("label", label.len())?;
        let (p, q) = group();
        let k = nums("pk", pk.as_bytes(), W, 5)?;
        let r = below(rng, &q)?;
        let (u1, u2) = (k[0].modpow(&r, &p), k[1].modpow(&r, &p));
        let e = k[4].modpow(&r, &p) * pad(pt) % &p;
        let a = alpha(&u1, &u2, &e, label);
        let v = k[2].modpow(&r, &p) * k[3].modpow(&(r * a % &q), &p) % &p;
        Ok(join(&[&u1, &u2, &e, &v], W).to_vec())
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        SK_LEN.check("sk", sk.len())?;
        CT_LEN.check("ct", ct.len())?;
        CTX_LEN.check("label", label.len())?;
        let (p, q) = group();
        let s = nums("sk", sk.as_bytes(), W, 5)?;
        let c = nums("ct", ct, W, 4)?;
        let one = BigUint::from(1u8);
        // u1 and u2 must be proper elements of the prime-order subgroup
        if c.iter().any(|x| x >= &p) || c[..2].iter().any(|u| u == &one || u.modpow(&q, &p) != one)
        {
            return Err(Error::AuthenticationFailed);
        }
        let a = alpha(&c[0], &c[1], &c[2], label);
        let v = c[0].modpow(&((&s[0] + &s[2] * &a) % &q), &p)
            * c[1].modpow(&((&s[1] + &s[3] * &a) % &q), &p)
            % &p;
        if v != c[3] || s[4] >= q {
            return Err(Error::AuthenticationFailed);
        }
        unpad(&(&c[2] * c[0].modpow(&(&q - &s[4]), &p) % &p))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pke>> {
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A deterministic stream of any length (test only).
    struct Stream(u64);
    impl EntropySource for Stream {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for o in out {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *o = (self.0 >> 56) as u8;
            }
            Ok(())
        }
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let sk = PrivateKey::from_bytes(&unhex(&v["sk_hex"]), SK_LEN).unwrap();
            let pk = PublicKey::from_bytes(&unhex(&v["pk_hex"]), PK_LEN).unwrap();
            let (ct, msg, label) = (
                unhex(&v["ct_hex"]),
                unhex(&v["msg_hex"]),
                unhex(&v["label_hex"]),
            );
            assert_eq!(S.decrypt(&sk, &ct, &label).unwrap()[..], msg);
            let own = S.encrypt(&pk, &msg, &label, &mut Stream(3)).unwrap();
            assert_eq!(S.decrypt(&sk, &own, &label).unwrap()[..], msg);
            let mut bad = ct.clone();
            bad[ct.len() - 1] ^= 1;
            assert_eq!(
                S.decrypt(&sk, &bad, &label).err(),
                Some(Error::AuthenticationFailed)
            );
        }
    }

    #[test]
    fn keygen_and_errors() {
        let (pk, sk) = S.keygen(&mut Stream(5)).unwrap();
        let c = S.encrypt(&pk, b"abc", b"", &mut Stream(6)).unwrap();
        assert_eq!(S.decrypt(&sk, &c, b"").unwrap()[..], b"abc"[..]);
        assert!(S.encrypt(&pk, &[1; 255], b"", &mut Stream(6)).is_err());
        assert!(S.decrypt(&sk, &[], b"").is_err());
        let mut dry = nextssl_core::testing::FixedEntropy::new(&[0u8; 1]);
        assert!(S.keygen(&mut dry).is_err());
    }
}
