//! Cocks identity-based encryption. The scheme steps follow cocks.py of pycocks; the big-number or group arithmetic is
//! the crate named in algo.toml. Every bit is encrypted alone, as two numbers modulo a 2048-bit n: 4096 bytes for one
//! byte, at most 64 bytes. The public key is the modulus of the authority followed by the identity, the private key is
//! r, the modulus and the identity. The identity is hashed as in pycocks. Chosen-plaintext security only: a ciphertext
//! can be changed without an error. Not constant time.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use num_bigint_dig::{prime::probably_prime, BigUint, ModInverse};

use sha2::{Digest, Sha512};

/// Bytes of the modulus.
const N: usize = 256;
const ID: usize = 1024;
/// Two numbers for each bit.
const BYTE: usize = 16 * N;
const MAX: usize = 64;
const PK: Len = Len::range(N + 1, N + ID);
const SK: Len = Len::range(2 * N + 1, 2 * N + ID);
const OUT: Len = Len::range(1, MAX);
const CT: Len = Len::range(BYTE, MAX * BYTE);
const CTX: Len = Len::fixed(0);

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

/// The Jacobi symbol of `a` over the odd number `n`.
fn jacobi(a: &BigUint, n: &BigUint) -> i8 {
    let zero = BigUint::default();
    let low = |v: &BigUint, m: u8| (v % m).to_bytes_be()[0];
    let (mut n, mut t) = (n.clone(), 1i8);
    let mut a = a % &n;
    while a != zero {
        while low(&a, 2) == 0 {
            a >>= 1;
            if matches!(low(&n, 8), 3 | 5) {
                t = -t;
            }
        }
        if low(&a, 4) == 3 && low(&n, 4) == 3 {
            t = -t;
        }
        (a, n) = (&n % &a, a);
    }
    if n == BigUint::from(1u8) {
        t
    } else {
        0
    }
}

/// The hashed identity: SHA-512 of the hexadecimal number, again until the Jacobi symbol is 1.
fn identity(id: &[u8], n: &BigUint) -> BigUint {
    let hash = |v: &BigUint| BigUint::from_bytes_be(&Sha512::digest(v.to_str_radix(16))) % n;
    let mut a = hash(&BigUint::from_bytes_be(id));
    while jacobi(&a, n) != 1 {
        a = hash(&a);
    }
    a
}

/// `r` with `r^2 = a` or `r^2 = -a`.
fn extract(p: &BigUint, q: &BigUint, id: &[u8]) -> Result<BigUint> {
    let n = p * q;
    let a = identity(id, &n);
    let base = if jacobi(&a, p) == 1 { a } else { &n - a };
    let r = base.modpow(&((&n + 5u8 - p - q) >> 3), &n);
    if &r * &r % &n != base {
        return Err(Error::Backend("no square root of the identity"));
    }
    Ok(r)
}

fn modulus(b: &[u8]) -> Result<BigUint> {
    let n = BigUint::from_bytes_be(b);
    if n.bits() != 8 * N || b[N - 1] % 2 == 0 {
        return Err(Error::InvalidInput(
            "the modulus must be odd and have 2048 bits",
        ));
    }
    Ok(n)
}

/// A prime that is 3 modulo 4.
fn blum(rng: &mut dyn EntropySource) -> Result<BigUint> {
    loop {
        let p = prime(rng, 4 * N, &BigUint::default())?;
        if &p % 4u8 == BigUint::from(3u8) {
            return Ok(p);
        }
    }
}

fn generate(id: &[u8], rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let (p, q) = (blum(rng)?, blum(rng)?);
    if p == q {
        return Err(Error::EntropyFailure("the entropy source repeats"));
    }
    let pk = [&join(&[&(&p * &q)], N)[..], id].concat();
    let sk = Zeroizing::new([&join(&[&extract(&p, &q, id)?], N)[..], &pk].concat());
    Ok((pk, sk))
}

fn encrypt(pk: &[u8], pt: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let n = modulus(&pk[..N])?;
    let a = identity(&pk[N..], &n);
    let mut out = Vec::with_capacity(pt.len() * BYTE);
    for i in 0..8 * pt.len() {
        let want = if pt[i / 8] >> (7 - i % 8) & 1 == 1 {
            1
        } else {
            -1
        };
        for minus in [false, true] {
            let t = loop {
                let t = below(rng, &n)?;
                if jacobi(&t, &n) == want {
                    break t;
                }
            };
            let v = &a * inv(&t, &n)? % &n;
            let c = if minus { t + &n - v } else { t + v } % &n;
            out.extend_from_slice(&join(&[&c], N));
        }
    }
    Ok(out)
}

fn decrypt(sk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ct.len() % BYTE != 0 {
        return Err(Error::InvalidInput(
            "the ciphertext is not a whole number of bytes",
        ));
    }
    let n = modulus(&sk[N..2 * N])?;
    let r = BigUint::from_bytes_be(&sk[..N]);
    let a = identity(&sk[2 * N..], &n);
    let square = &r * &r % &n;
    let second = if square == a {
        false
    } else if square == &n - a {
        true
    } else {
        return Err(Error::InvalidInput(
            "the key does not belong to the identity",
        ));
    };
    let mut out = Zeroizing::new(vec![0u8; ct.len() / BYTE]);
    for (i, c) in ct.chunks(2 * N).enumerate() {
        let c = BigUint::from_bytes_be(if second { &c[N..] } else { &c[..N] });
        match jacobi(&(c + &r * 2u8), &n) {
            1 => out[i / 8] |= 1 << (7 - i % 8),
            -1 => {}
            _ => return Err(Error::AuthenticationFailed),
        }
    }
    Ok(out)
}

struct Alg {
    id: Vec<u8>,
}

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
        let (pk, sk) = generate(&self.id, rng)?;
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
        encrypt(pk.as_bytes(), pt, rng)
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        SK.check("sk", sk.len())?;
        CT.check("ct", ct.len())?;
        CTX.check("label", label.len())?;
        decrypt(sk.as_bytes(), ct)
    }
}

/// Registry constructor. `id`: the identity whose key a key generation makes.
pub fn new(params: &Params) -> Result<Box<dyn Pke>> {
    let id = params.opt_bytes("id")?.unwrap_or(b"user").to_vec();
    nextssl_core::check_len("id", id.len(), 1, 1024)?;
    Ok(Box::new(Alg { id }))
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
            let num = |n: &str| BigUint::from_bytes_be(&h(n));
            assert_eq!(
                join(
                    &[&extract(&num("p_hex"), &num("q_hex"), &h("identity_hex")).unwrap()],
                    N
                )[..],
                h("sk_hex")[..N]
            );
            assert_eq!(
                decrypt(&h("sk_hex"), &h("ct_hex")).unwrap()[..],
                h("msg_hex")
            );
            let own = encrypt(&h("pk_hex"), b"\x5a", &mut Stream(6)).unwrap();
            assert_eq!(decrypt(&h("sk_hex"), &own).unwrap()[..], [0x5A]);
            assert!(decrypt(&h("sk_hex"), &own[1..]).is_err());
        }
    }

    #[test]
    fn keygen() {
        let a = new(&Params::new()).unwrap();
        let (pk, sk) = a.keygen(&mut Stream(4)).unwrap();
        let c = a.encrypt(&pk, b"ok", b"", &mut Stream(5)).unwrap();
        assert_eq!(a.decrypt(&sk, &c, b"").unwrap()[..], *b"ok");
        assert!(a.encrypt(&pk, b"", b"", &mut Stream(5)).is_err());
    }
}
