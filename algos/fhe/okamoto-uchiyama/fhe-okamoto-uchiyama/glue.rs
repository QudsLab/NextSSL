//! Okamoto-Uchiyama encryption (EUROCRYPT 1998), n = p^2 q. The scheme steps follow Rog3rSm1th/okamoto-uchiyama-rs
//! commit b5ea258a5e21; the big-number or group arithmetic is the crate named in algo.toml. Sums are correct while they
//! stay below p. Numbers are big-endian with the byte length of the modulus; the plaintext is a big-endian number,
//! decryption returns it without leading zeros. Not constant time.

use nextssl_core::{
    EntropySource, Error, He, HeKeys, HeOp, Len, Params, PrivateKey, PublicKey, Result, Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};

/// Default modulus length.
const BITS: usize = 2048;
/// Numbers in the public and secret key, and ciphertext bytes per modulus byte.
const NPK: usize = 3;
const NSK: usize = 3;
const CTW: usize = 1;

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
/// The number width of a key made of `n` numbers: the modulus length in bytes, 128 to 1024.
fn width(what: &'static str, len: usize, n: usize) -> Result<usize> {
    if len % n != 0 || !(128..=1024).contains(&(len / n)) {
        return Err(Error::InvalidLength {
            what,
            got: len,
            min: 128 * n,
            max: 1024 * n,
        });
    }
    Ok(len / n)
}

struct S;

/// The ciphertext modulus.
fn modulus(n: &BigUint) -> BigUint {
    n.clone()
}

fn number(m: &BigUint) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(m.to_bytes_be())
}

impl He for S {
    fn ops(&self) -> &'static [HeOp] {
        &[HeOp::Add]
    }

    /// `params`: empty (2048 bits) or the modulus length in bits as two big-endian bytes (1024 to 8192, a multiple of 64).
    fn keygen(&self, params: &[u8], rng: &mut dyn EntropySource) -> Result<HeKeys> {
        let bits = match params {
            [] => BITS,
            [a, b] => usize::from(u16::from_be_bytes([*a, *b])),
            _ => return Err(Error::InvalidInput("parameters are 0 or 2 bytes")),
        };
        if !(1024..=8192).contains(&bits) || bits % 64 != 0 {
            return Err(Error::InvalidInput("unsupported modulus length"));
        }
        let w = bits / 8;
        let third = bits / 3;
        let (p, q, n) = loop {
            let p = prime(rng, third, &BigUint::default())?;
            let q = prime(rng, bits - 2 * third, &BigUint::default())?;
            let n = &p * &p * &q;
            // the plaintext bound of `encrypt` needs the full length
            if p != q && n.bits() + 1 >= bits {
                break (p, q, n);
            }
        };
        let _ = q;
        let pp = &p * &p;
        let g = loop {
            let g = below(rng, &n)?;
            let t = g.modpow(&(&p - 1u8), &pp);
            if &t % &p == BigUint::from(1u8) && t != BigUint::from(1u8) {
                break g;
            }
        };
        let h = g.modpow(&n, &n);
        let pk = join(&[&n, &g, &h], w);
        let sk = join(&[&n, &p, &g], w);
        let public = PublicKey::from_bytes(&pk, Len::fixed(NPK * w))?;
        Ok(HeKeys {
            secret: PrivateKey::from_bytes(&sk, Len::fixed(NSK * w))?,
            eval: PublicKey::from_bytes(&pk, Len::fixed(NPK * w))?,
            public,
        })
    }

    fn encrypt(
        &self,
        public: &PublicKey,
        pt: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        let w = width("pk", public.len(), NPK)?;
        let k = nums("pk", public.as_bytes(), w, NPK)?;
        let n = &k[0];
        let m = BigUint::from_bytes_be(pt);
        // p has a third of the modulus bits: everything below 2^(bits / 3 - 1) is below p
        if m.bits() >= 8 * w / 3 {
            return Err(Error::InvalidInput(
                "the plaintext is longer than a third of the modulus",
            ));
        }
        let c = k[1].modpow(&m, n) * k[2].modpow(&below(rng, n)?, n) % n;
        Ok(join(&[&c], CTW * w).to_vec())
    }

    fn decrypt(&self, secret: &PrivateKey, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let w = width("sk", secret.len(), NSK)?;
        let k = nums("sk", secret.as_bytes(), w, NSK)?;
        let c = nums("ct", ct, CTW * w, 1)?.remove(0);
        let (p, g) = (&k[1], &k[2]);
        let (e, pp) = (p - 1u8, p * p);
        let l = |x: &BigUint| {
            let t = x.modpow(&e, &pp);
            if &t % p == BigUint::from(1u8) {
                Ok((t - 1u8) / p)
            } else {
                Err(Error::InvalidInput(
                    "the ciphertext is not valid for this key",
                ))
            }
        };
        let m = l(&c)? * inv(&l(g)?, p)? % p;
        Ok(number(&m))
    }

    fn eval(&self, op: HeOp, cts: &[&[u8]], evk: &PublicKey) -> Result<Vec<u8>> {
        if op != HeOp::Add {
            return Err(Error::Unsupported);
        }
        let [a, b] = cts else {
            return Err(Error::InvalidInput("addition takes two ciphertexts"));
        };
        let w = width("evk", evk.len(), NPK)?;
        let n = nums("evk", evk.as_bytes(), w, NPK)?.remove(0);
        let (a, b) = (nums("ct", a, CTW * w, 1)?, nums("ct", b, CTW * w, 1)?);
        let c = &a[0] * &b[0] % modulus(&n);
        Ok(join(&[&c], CTW * w).to_vec())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn He>> {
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
            let (sk, pk) = (unhex(&v["sk_hex"]), unhex(&v["pk_hex"]));
            let sk = PrivateKey::from_bytes(&sk, Len::fixed(sk.len())).unwrap();
            let pk = PublicKey::from_bytes(&pk, Len::fixed(pk.len())).unwrap();
            let (c1, c2) = (unhex(&v["ct_hex"]), unhex(&v["ct2_hex"]));
            assert_eq!(S.decrypt(&sk, &c1).unwrap()[..], unhex(&v["pt_hex"]));
            assert_eq!(S.decrypt(&sk, &c2).unwrap()[..], unhex(&v["pt2_hex"]));
            let sum = S.eval(HeOp::Add, &[&c1, &c2], &pk).unwrap();
            assert_eq!(sum, unhex(&v["sum_ct_hex"]));
            assert_eq!(S.decrypt(&sk, &sum).unwrap()[..], unhex(&v["sum_hex"]));
            let own = S
                .encrypt(&pk, &unhex(&v["pt_hex"]), &mut Stream(3))
                .unwrap();
            assert_eq!(S.decrypt(&sk, &own).unwrap()[..], unhex(&v["pt_hex"]));
        }
    }

    #[test]
    fn keygen_and_errors() {
        let k = S.keygen(&1024u16.to_be_bytes(), &mut Stream(5)).unwrap();
        let c = S.encrypt(&k.public, &[7], &mut Stream(6)).unwrap();
        assert_eq!(S.decrypt(&k.secret, &c).unwrap()[..], [7]);
        assert!(S.encrypt(&k.public, &[0xFF; 1200], &mut Stream(6)).is_err());
        assert!(S.decrypt(&k.secret, &c[1..]).is_err());
        assert!(S.keygen(&[0, 1], &mut Stream(5)).is_err());
        let mut dry = nextssl_core::testing::FixedEntropy::new(&[0u8; 1]);
        assert!(S.keygen(&[], &mut dry).is_err());
    }
}
