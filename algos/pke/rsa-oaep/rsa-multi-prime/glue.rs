//! RSAES-OAEP with a modulus of three primes. The scheme steps follow RFC 8017 (multi-prime RSA); the big-number or
//! group arithmetic is the crate named in algo.toml. SHA-256 and MGF1-SHA-256, 3072-bit modulus of three 1024-bit
//! primes, e = 65537. The public key is the modulus, the private key the three primes. Not constant time.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};

use sha2::{Digest, Sha256};

/// Bytes of the modulus and of each of the three primes.
const K: usize = 384;
const W: usize = 128;
const E: u32 = 65537;
const PK: Len = Len::fixed(K);
const SK: Len = Len::fixed(3 * W);
const CT: Len = Len::fixed(K);
const OUT: Len = Len::range(0, K - 66);
const CTX: Len = Len::range(0, 1 << 16);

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

/// `data` with MGF1-SHA-256 of `seed` added.
fn mask(seed: &[u8], data: &mut [u8]) {
    for (i, c) in (0u32..).zip(data.chunks_mut(32)) {
        let h = Sha256::new()
            .chain_update(seed)
            .chain_update(i.to_be_bytes())
            .finalize();
        c.iter_mut().zip(h).for_each(|(a, b)| *a ^= b);
    }
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let e = BigUint::from(E);
    let mut p: Vec<BigUint> = Vec::new();
    for _ in 0..1000 {
        while p.len() < 3 {
            let v = prime(rng, 8 * W, &BigUint::default())?;
            if &v % &e != BigUint::from(1u8) && !p.contains(&v) {
                p.push(v);
            }
        }
        let n = &p[0] * &p[1] * &p[2];
        if n.bits() == 8 * K {
            return Ok((n.to_bytes_be(), join(&[&p[0], &p[1], &p[2]], W)));
        }
        // the product was too short: a new prime for the first one
        p.remove(0);
    }
    Err(Error::EntropyFailure("no usable primes"))
}

fn encrypt(pk: &[u8], pt: &[u8], label: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let n = BigUint::from_bytes_be(pk);
    if n.bits() != 8 * K || pk[K - 1] % 2 == 0 {
        return Err(Error::InvalidInput(
            "the modulus must be odd and have 3072 bits",
        ));
    }
    let mut em = Zeroizing::new(vec![0u8; K]);
    rng.fill(&mut em[1..33])?;
    em[33..65].copy_from_slice(&Sha256::digest(label));
    em[K - pt.len() - 1] = 1;
    em[K - pt.len()..].copy_from_slice(pt);
    let (seed, db) = em[1..].split_at_mut(32);
    mask(seed, db);
    mask(db, seed);
    let c = BigUint::from_bytes_be(&em).modpow(&BigUint::from(E), &n);
    Ok(join(&[&c], K).to_vec())
}

/// RSADP with the factors, step 2.b of RFC 8017, section 5.1.2.
fn private(sk: &[u8], c: &BigUint) -> Result<BigUint> {
    let p = nums("sk", sk, W, 3)?;
    let one = BigUint::from(1u8);
    if p.iter().any(|p| p.bits() != 8 * W || p % 2u8 != one) || c >= &(&p[0] * &p[1] * &p[2]) {
        return Err(Error::InvalidInput(
            "the primes must be odd and have 1024 bits, the ciphertext be below the modulus",
        ));
    }
    let (mut m, mut r) = (BigUint::default(), one.clone());
    for p in &p {
        let d = inv(&BigUint::from(E), &(p - &one))?;
        let mi = c.modpow(&d, p);
        // m + R * ((mi - m) * R^-1 mod p)
        let h = (mi + p - &m % p) * inv(&(&r % p), p)? % p;
        m += &r * h;
        r *= p;
    }
    Ok(m)
}

fn decrypt(sk: &[u8], ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let c = BigUint::from_bytes_be(ct);
    let n: BigUint = nums("sk", sk, W, 3)?.iter().product();
    if c >= n {
        return Err(Error::AuthenticationFailed);
    }
    let mut em = join(&[&private(sk, &c)?], K);
    let zero = em[0];
    let (seed, db) = em[1..].split_at_mut(32);
    mask(db, seed);
    mask(seed, db);
    // one error for everything, after looking at every byte
    let mut bad = zero | u8::from(!nextssl_core::ct_eq(&db[..32], &Sha256::digest(label)));
    let (mut found, mut start) = (0u8, 0usize);
    for (i, b) in db.iter().enumerate().skip(32) {
        let is_one = u8::from(*b == 1) & (1 - found);
        bad |= (1 - found) & (1 - is_one) & u8::from(*b != 0);
        start |= usize::from(is_one).wrapping_neg() & (i + 1);
        found |= is_one;
    }
    if bad != 0 || found == 0 {
        return Err(Error::AuthenticationFailed);
    }
    Ok(Zeroizing::new(db[start..].to_vec()))
}

struct Alg;

impl Pke for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            ct: Some(CT),
            out: Some(OUT),
            ctx: Some(CTX),
            ..Sizes::NONE
        }
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let (pk, sk) = generate(rng)?;
        Ok((
            PublicKey::from_bytes(&pk, PK)?,
            PrivateKey::from_bytes(&sk[..], SK)?,
        ))
    }

    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        PK.check("pk", pk.len())?;
        OUT.check("plaintext", pt.len())?;
        CTX.check("label", label.len())?;
        encrypt(pk.as_bytes(), pt, label, rng)
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        SK.check("sk", sk.len())?;
        CT.check("ct", ct.len())?;
        CTX.check("label", label.len())?;
        decrypt(sk.as_bytes(), ct, label)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pke>> {
    Ok(Box::new(Alg))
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
            let h = |n: &str| unhex(&v[n]);
            struct Fixed(Vec<u8>);
            impl EntropySource for Fixed {
                fn fill(&mut self, out: &mut [u8]) -> Result<()> {
                    out.copy_from_slice(&self.0);
                    Ok(())
                }
            }
            let mut ct = encrypt(
                &h("pk_hex"),
                &h("msg_hex"),
                &h("label_hex"),
                &mut Fixed(h("rnd_hex")),
            )
            .unwrap();
            assert_eq!(ct, h("ct_hex"));
            assert_eq!(
                decrypt(&h("sk_hex"), &ct, &h("label_hex")).unwrap()[..],
                h("msg_hex")
            );
            assert_eq!(
                decrypt(&h("sk_hex"), &ct, b"x").err(),
                Some(Error::AuthenticationFailed)
            );
            ct[200] ^= 1;
            assert_eq!(
                decrypt(&h("sk_hex"), &ct, &h("label_hex")).err(),
                Some(Error::AuthenticationFailed)
            );
        }
        let (pk, sk) = Alg.keygen(&mut Stream(4)).unwrap();
        let c = Alg.encrypt(&pk, &[7; 318], b"l", &mut Stream(5)).unwrap();
        assert_eq!(Alg.decrypt(&sk, &c, b"l").unwrap()[..], [7; 318]);
        assert!(Alg.encrypt(&pk, &[7; 319], b"l", &mut Stream(5)).is_err());
    }
}
