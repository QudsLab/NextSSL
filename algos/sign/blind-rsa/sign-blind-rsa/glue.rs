//! RSA blind signature RSABSSA-SHA384-PSS-Randomized, 2048 to 4096-bit modulus. The scheme steps follow RFC 9474,
//! section 4; the big-number or group arithmetic is the crate named in algo.toml. `sign` runs client and server
//! (`blind`, `blind_sign` and the unblinding) in one call. The signature is the 32-byte random prefix of the message
//! followed by the RSA signature. The public exponent is 65537; new keys have 2048 bits. Not constant time.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};
use sha2::{Digest, Sha384};

const PK: Len = Len::range(256, 512);
const SK: Len = Len::range(512, 1024);
const SIG: Len = Len::range(288, 544);
const CTX: Len = Len::fixed(0);
/// Length of the salt.
const SALT: usize = 48;
/// Length of the random prefix of the message.
const PREFIX: usize = 32;
const HASH: usize = 48;
type Hash = Sha384;

/// Public exponent.
const E: u32 = 65537;

/// The modulus of a public key of 2048 to 4096 bits.
fn modulus(b: &[u8]) -> Result<BigUint> {
    PK.check("pk", b.len())?;
    let n = BigUint::from_bytes_be(b);
    if n.bits() != 8 * b.len() || &n % 2u8 == BigUint::default() {
        return Err(Error::InvalidInput(
            "the modulus must be odd and fill its bytes",
        ));
    }
    Ok(n)
}

/// The modulus bytes, the modulus and the private exponent.
fn private(sk: &[u8]) -> Result<(&[u8], BigUint, BigUint)> {
    if sk.len() % 2 != 0 {
        return Err(Error::InvalidInput(
            "the private key is the modulus and the exponent",
        ));
    }
    let (n, d) = sk.split_at(sk.len() / 2);
    Ok((n, modulus(n)?, BigUint::from_bytes_be(d)))
}

/// MGF1 of RFC 8017.
fn mgf1(seed: &[u8], n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + HASH);
    for i in 0u32.. {
        if out.len() >= n {
            break;
        }
        out.extend_from_slice(
            &Hash::new()
                .chain_update(seed)
                .chain_update(i.to_be_bytes())
                .finalize(),
        );
    }
    out.truncate(n);
    out
}

/// The private operation; the result is checked with the public exponent, so that a fault gives no key.
fn private_op(n: &BigUint, d: &BigUint, m: &BigUint) -> Result<BigUint> {
    if m >= n {
        return Err(Error::InvalidInput("the value is not below the modulus"));
    }
    let s = m.modpow(d, n);
    if &s.modpow(&BigUint::from(E), n) != m {
        return Err(Error::InvalidInput(
            "the private key does not fit its modulus",
        ));
    }
    Ok(s)
}

/// EMSA-PSS-ENCODE of RFC 8017 for `bits` bits.
fn encode(msg: &[u8], salt: &[u8], bits: usize) -> Result<Vec<u8>> {
    let len = bits.div_ceil(8);
    let h = Hash::new()
        .chain_update([0; 8])
        .chain_update(Hash::digest(msg))
        .chain_update(salt)
        .finalize();
    let n = len
        .checked_sub(HASH + salt.len() + 2)
        .ok_or(Error::InvalidInput("the modulus is too short"))?;
    let mut em = vec![0u8; n];
    em.push(1);
    em.extend_from_slice(salt);
    em.iter_mut()
        .zip(mgf1(&h, len - HASH - 1))
        .for_each(|(a, b)| *a ^= b);
    em[0] &= 0xFF >> (8 * len - bits);
    em.extend_from_slice(&h);
    em.push(0xBC);
    Ok(em)
}

/// EMSA-PSS-VERIFY with the fixed salt length.
fn matches(msg: &[u8], em: &[u8], bits: usize) -> bool {
    let len = bits.div_ceil(8);
    if em.len() != len || em[len - 1] != 0xBC || em[0] & !(0xFF >> (8 * len - bits)) != 0 {
        return false;
    }
    let (masked, h) = em[..len - 1].split_at(len - HASH - 1);
    let mut db: Vec<u8> = masked
        .iter()
        .zip(mgf1(h, masked.len()))
        .map(|(a, b)| a ^ b)
        .collect();
    db[0] &= 0xFF >> (8 * len - bits);
    let salt = db.split_off(db.len() - SALT);
    encode(msg, &salt, bits).is_ok_and(|e| e == em)
}

fn blind_with(n: &BigUint, em: &[u8], r: &BigUint) -> Result<BigUint> {
    let m = BigUint::from_bytes_be(em);
    inv(&m, n)?;
    Ok(m * r.modpow(&BigUint::from(E), n) % n)
}

/// Client, step 1: the blinded value of the prepared message and the inverse of the blinding factor.
pub fn blind(
    n: &BigUint,
    prepared: &[u8],
    rng: &mut dyn EntropySource,
) -> Result<(BigUint, BigUint)> {
    let mut salt = [0u8; SALT];
    rng.fill(&mut salt)?;
    let em = encode(prepared, &salt, n.bits() - 1)?;
    let r = below(rng, n)?;
    Ok((blind_with(n, &em, &r)?, inv(&r, n)?))
}

/// Server: the signature of the blinded value.
pub fn blind_sign(n: &BigUint, d: &BigUint, blinded: &BigUint) -> Result<BigUint> {
    private_op(n, d, blinded)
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

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let e = BigUint::from(E);
    let (n, d) = loop {
        let p = prime(rng, 1024, &BigUint::default())?;
        let q = prime(rng, 1024, &BigUint::default())?;
        let phi = (&p - 1u8) * (&q - 1u8);
        if p != q && &phi % E != BigUint::default() {
            break (p * q, inv(&e, &phi)?);
        }
    };
    Ok((join(&[&n], 256).to_vec(), join(&[&n, &d], 256)))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let (nb, n, d) = private(sk)?;
    let mut out = vec![0u8; PREFIX];
    rng.fill(&mut out)?;
    let prepared = [&out[..], msg].concat();
    let (blinded, u) = blind(&n, &prepared, rng)?;
    // client, step 2: remove the blinding and check the signature
    let s = join(&[&(blind_sign(&n, &d, &blinded)? * u % &n)], nb.len());
    out.extend_from_slice(&s);
    if !verify(nb, msg, &out)? {
        return Err(Error::Backend("the blind signature is wrong"));
    }
    Ok(out)
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let n = modulus(pk)?;
    let (prefix, sig) = sig.split_at(PREFIX);
    let prepared = [prefix, msg].concat();
    let s = BigUint::from_bytes_be(sig);
    if sig.len() != pk.len() || s >= n {
        return Ok(false);
    }
    let em = join(&[&s.modpow(&BigUint::from(E), &n)], pk.len()).to_vec();
    Ok(matches(&prepared, &em, n.bits() - 1))
}

struct S;

impl Sign for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            sig: Some(SIG),
            seed: Some(Len::fixed(0)),
            ctx: Some(CTX),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let (pk, sk) = generate(rng)?;
        Ok((
            PublicKey::from_bytes(&pk, PK)?,
            PrivateKey::from_bytes(&sk, SK)?,
        ))
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        SK.check("sk", sk.len())?;
        CTX.check("ctx", ctx.len())?;
        Signature::from_vec(sign(sk.as_bytes(), msg, rng)?, SIG)
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        PK.check("pk", pk.len())?;
        SIG.check("sig", sig.len())?;
        CTX.check("ctx", ctx.len())?;
        verify(pk.as_bytes(), msg, sig.as_bytes())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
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
            let (pk, msg) = (unhex(&v["pk_hex"]), unhex(&v["msg_hex"]));
            assert!(
                verify(&pk, &msg, &unhex(&v["sig_hex"])).unwrap(),
                "{}",
                v["id"]
            );
            let sig = sign(&unhex(&v["sk_hex"]), &msg, &mut Stream(4)).unwrap();
            assert!(verify(&pk, &msg, &sig).unwrap(), "{}", v["id"]);
        }
    }

    #[test]
    fn round_trip() {
        let (pk, sk) = S.keygen(&mut Stream(5)).unwrap();
        let mut sig = S
            .sign(&sk, b"message", &[], &mut Stream(6))
            .unwrap()
            .as_bytes()
            .to_vec();
        assert!(verify(pk.as_bytes(), b"message", &sig).unwrap());
        assert!(!verify(pk.as_bytes(), b"massage", &sig).unwrap());
        for i in [0, sig.len() / 2, sig.len() - 1] {
            sig[i] ^= 1;
            assert!(
                !verify(pk.as_bytes(), b"message", &sig).unwrap_or(false),
                "byte {i}"
            );
            sig[i] ^= 1;
        }
    }

    /// Every value of the RFC, with its salt and blinding factor.
    #[test]
    fn rfc_9474() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = &j["vectors"][0];
        let h = |n: &str| unhex(&v[n]);
        let (_, n, d) = private(&h("sk_hex"))
            .map(|(a, b, c)| (a.to_vec(), b, c))
            .unwrap();
        let prepared = h("prepared_hex");
        let em = encode(&prepared, &h("salt_hex"), 8 * 512 - 1).unwrap();
        assert_eq!(
            BigUint::from_bytes_be(&em),
            BigUint::from_bytes_be(&h("encoded_hex"))
        );
        let u = BigUint::from_bytes_be(&h("inverse_hex"));
        let r = inv(&u, &n).unwrap();
        let blinded = blind_with(&n, &em, &r).unwrap();
        assert_eq!(blinded, BigUint::from_bytes_be(&h("blinded_hex")));
        let s = blind_sign(&n, &d, &blinded).unwrap();
        assert_eq!(s, BigUint::from_bytes_be(&h("blind_sig_hex")));
        assert_eq!(join(&[&(s * u % &n)], 512).to_vec(), h("sig_hex")[32..]);
    }
}
