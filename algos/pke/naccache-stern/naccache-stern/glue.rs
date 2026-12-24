//! Naccache-Stern encryption (ACM CCS 1998), 2048-bit modulus, sigma = product of the 30 odd primes up to 127. The
//! scheme steps follow bcgit/bc-java, NaccacheSternEngine and NaccacheSternKeyPairGenerator; the big-number or group
//! arithmetic is the crate named in algo.toml. The message is encoded with a 1 byte in front. No ciphertext integrity
//! (IND-CPA only). Not constant time.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};

const PK_LEN: Len = Len::fixed(512);
const SK_LEN: Len = Len::fixed(768);
const CT_LEN: Len = Len::fixed(256);
const OUT_LEN: Len = Len::range(0, 19);
const CTX_LEN: Len = Len::fixed(0);
const W: usize = 256;
/// The small primes; sigma is their product.
const SMALL: [u8; 30] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127,
];

fn sigma() -> BigUint {
    SMALL.iter().fold(BigUint::from(1u8), |a, &s| a * s)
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
/// A random prime `f(v) = v * step + 1` (or `v` itself for step 0) of exactly `bits` bits whose top two bits are set.
fn prime(rng: &mut dyn EntropySource, bits: usize, step: &BigUint) -> Result<BigUint> {
    let mut b = Zeroizing::new(vec![0u8; bits.div_ceil(8)]);
    for _ in 0..200_000 {
        rng.fill(&mut b)?;
        let mut v = BigUint::from_bytes_be(&b) >> (8 * b.len() - bits);
        v |= BigUint::from(3u8) << (bits - 2);
        if step.bits() == 0 {
            v |= BigUint::from(1u8);
        } else {
            v = &v / step * step + 1u8;
        }
        if v.bits() == bits && probably_prime(&v, 24) {
            return Ok(v);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable prime",
    ))
}
/// `a^-1 mod m`.
fn inv(a: &BigUint, m: &BigUint) -> Result<BigUint> {
    a.clone()
        .mod_inverse(m)
        .and_then(|v| v.to_biguint())
        .ok_or(Error::InvalidInput("a value has no inverse"))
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
        let one = BigUint::from(1u8);
        let u = SMALL[..15].iter().fold(BigUint::from(2u8), |a, &s| a * s);
        let v = SMALL[15..].iter().fold(BigUint::from(2u8), |a, &s| a * s);
        // p = 2 a u p' + 1 and q = 2 b v q' + 1: the cofactors are random instead of split into a large and a 24-bit prime
        let sig = sigma();
        let coprime = |p: &BigUint, own: &BigUint| {
            let c = (p - 1u8) / own;
            SMALL.iter().all(|&s| &c % s != BigUint::default())
        };
        let pick = |rng: &mut dyn EntropySource, own: &BigUint| loop {
            let p = prime(rng, 1024, own)?;
            if coprime(&p, own) {
                return Ok::<_, Error>(p);
            }
        };
        let (p, q) = (pick(rng, &u)?, pick(rng, &v)?);
        let n = &p * &q;
        let phi = (&p - 1u8) * (&q - 1u8);
        debug_assert!(&phi % &sig == BigUint::default());
        let g = loop {
            let g = below(rng, &n)?;
            if SMALL.iter().all(|&s| g.modpow(&(&phi / s), &n) != one) {
                break g;
            }
        };
        let pk = join(&[&n, &g], W);
        let sk = join(&[&n, &g, &phi], W);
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
        let k = nums("pk", pk.as_bytes(), W, 2)?;
        let (n, g) = (&k[0], &k[1]);
        let c = below(rng, n)?.modpow(&sigma(), n) * g.modpow(&pad(pt), n) % n;
        Ok(join(&[&c], W).to_vec())
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        SK_LEN.check("sk", sk.len())?;
        CT_LEN.check("ct", ct.len())?;
        CTX_LEN.check("label", label.len())?;
        let k = nums("sk", sk.as_bytes(), W, 3)?;
        let (n, g, phi) = (&k[0], &k[1], &k[2]);
        let c = BigUint::from_bytes_be(ct);
        let sig = sigma();
        let mut m = BigUint::default();
        // the plaintext modulo each small prime from c^(phi / s), then the Chinese remainder theorem
        for &s in &SMALL {
            let e = phi / s;
            let (a, b) = (c.modpow(&e, n), g.modpow(&e, n));
            let mut t = BigUint::from(1u8);
            let mut digit = None;
            for i in 0..s {
                if t == a {
                    digit = Some(i);
                }
                t = t * &b % n;
            }
            let part = &sig / s;
            let back = inv(&(&part % s), &BigUint::from(s))?;
            m += part * back * digit.ok_or(Error::AuthenticationFailed)?;
        }
        unpad(&(m % sig))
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
        }
    }

    #[test]
    fn keygen_and_errors() {
        let (pk, sk) = S.keygen(&mut Stream(5)).unwrap();
        let c = S.encrypt(&pk, b"abc", b"", &mut Stream(6)).unwrap();
        assert_eq!(S.decrypt(&sk, &c, b"").unwrap()[..], b"abc"[..]);
        assert!(S.encrypt(&pk, &[1; 20], b"", &mut Stream(6)).is_err());
        assert!(S.decrypt(&sk, &[], b"").is_err());
        let mut dry = nextssl_core::testing::FixedEntropy::new(&[0u8; 1]);
        assert!(S.keygen(&mut dry).is_err());
    }
}
