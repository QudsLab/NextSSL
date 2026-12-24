//! Blum-Goldwasser probabilistic encryption (CRYPTO 1984), 2048-bit Blum integer, 8 bits per squaring. The scheme steps
//! follow algorithm 8.56 of the Handbook with h = 8 (at most floor(lg lg n) = 11); the big-number or group arithmetic
//! is the crate named in algo.toml. No ciphertext integrity, and a decryption oracle reveals the key: for study only.
//! Not constant time.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};

const PK_LEN: Len = Len::fixed(256);
const SK_LEN: Len = Len::fixed(256);
const CT_LEN: Len = Len::range(256, 1048832);
const OUT_LEN: Len = Len::range(0, 1048576);
const CTX_LEN: Len = Len::fixed(0);
const W: usize = 256;

/// A prime of `bits` bits that is 3 modulo 4.
fn blum(rng: &mut dyn EntropySource, bits: usize) -> Result<BigUint> {
    loop {
        let p = prime(rng, bits, &BigUint::default())?;
        if &p % 4u8 == BigUint::from(3u8) {
            return Ok(p);
        }
    }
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
        let (p, q) = loop {
            let (p, q) = (blum(rng, 1024)?, blum(rng, 1024)?);
            if p != q {
                break (p, q);
            }
        };
        let pk = join(&[&(&p * &q)], W);
        let sk = join(&[&p, &q], W / 2);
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
        let n = BigUint::from_bytes_be(pk.as_bytes());
        if n.bits() != 8 * W {
            return Err(Error::InvalidInput("the modulus is not 2048 bits"));
        }
        let r = below(rng, &n)?;
        let mut x = &r * &r % &n;
        let mut out = vec![0u8; W];
        for b in pt {
            x = &x * &x % &n;
            out.push(b ^ (&x % 256u16).to_bytes_be()[0]);
        }
        x = &x * &x % &n;
        out[..W].copy_from_slice(&join(&[&x], W));
        Ok(out)
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        SK_LEN.check("sk", sk.len())?;
        CT_LEN.check("ct", ct.len())?;
        CTX_LEN.check("label", label.len())?;
        let k = nums("sk", sk.as_bytes(), W / 2, 2)?;
        let (p, q) = (&k[0], &k[1]);
        let n = p * q;
        let (head, body) = ct.split_at(W);
        let y = BigUint::from_bytes_be(head);
        if y >= n || y.bits() == 0 {
            return Err(Error::AuthenticationFailed);
        }
        // x_0 = y^(1 / 2^(t+1)): exponents ((p + 1) / 4)^(t + 1) mod (p - 1)
        let t = BigUint::from(body.len() as u64 + 1);
        let root = |m: &BigUint| {
            let e = ((m + 1u8) >> 2).modpow(&t, &(m - 1u8));
            y.modpow(&e, m)
        };
        let (u, v) = (root(p), root(q));
        let mut x = (v * p * inv(p, q)? + u * q * inv(q, p)?) % &n;
        let mut m = Zeroizing::new(Vec::with_capacity(body.len()));
        for b in body {
            x = &x * &x % &n;
            m.push(b ^ (&x % 256u16).to_bytes_be()[0]);
        }
        Ok(m)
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
        assert!(S.encrypt(&pk, &[1; 1048577], b"", &mut Stream(6)).is_err());
        assert!(S.decrypt(&sk, &[], b"").is_err());
        let mut dry = nextssl_core::testing::FixedEntropy::new(&[0u8; 1]);
        assert!(S.keygen(&mut dry).is_err());
    }
}
