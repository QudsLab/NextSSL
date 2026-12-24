//! Multilayered linkable spontaneous anonymous group signature, MLSAG, two rows. The scheme steps follow
//! monero-project/monero commit 83d90c7cc738, src/ringct/rctSigs.cpp, MLSAG_Gen with one linkable row (over
//! ristretto255); the big-number or group arithmetic is the crate named in algo.toml. Group: ristretto255, hash:
//! SHA-512. Public key: 2 to 64 members of two keys each (spending key P, commitment to zero C). Private key: position,
//! the two secrets, ring. The first 32 bytes of the signature are the key image.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::{Digest, Sha512};

const PK: Len = Len::range(128, 4096);
const SK: Len = Len::range(193, 4161);
const SIG: Len = Len::range(192, 4160);
const CTX: Len = Len::fixed(0);
/// Domain separation of every hash.
const LABEL: &[u8] = b"nextssl-ring-mlsag-v1";
/// Members of a ring; `generate` makes rings of 8.
const MAX: usize = 64;
const RING: usize = 8;
/// Two keys per member: the spending key and the commitment to zero.
const ROW: usize = 64;

fn ring_of(b: &[u8]) -> Result<Vec<[RistrettoPoint; 2]>> {
    if b.len() % ROW != 0 || !(2..=MAX).contains(&(b.len() / ROW)) {
        return Err(Error::InvalidInput(
            "a ring has 2 to 64 members of 64 bytes",
        ));
    }
    b.chunks(ROW)
        .map(|c| Ok([point(&c[..32])?, point(&c[32..])?]))
        .collect()
}

type Secret<'a> = (usize, [Scalar; 2], &'a [u8], Vec<[RistrettoPoint; 2]>);

/// Position, secrets, ring bytes and ring of a private key.
fn secret(sk: &[u8]) -> Result<Secret<'_>> {
    let (at, ring) = (usize::from(sk[0]), &sk[65..]);
    let x = [scalar(&sk[1..33])?, scalar(&sk[33..65])?];
    let keys = ring_of(ring)?;
    if keys.get(at) != Some(&x.map(|x| RistrettoPoint::mul_base(&x))) {
        return Err(Error::InvalidInput("the secrets do not belong to the ring"));
    }
    Ok((at, x, ring, keys))
}

/// The hash of member `i`'s spending key as a group element.
fn base(ring: &[u8], i: usize) -> RistrettoPoint {
    to_group(&[&ring[ROW * i..ROW * i + 32]])
}

/// The challenge after one member: message, both keys and the three commitments.
fn round(msg: &[u8], member: &[u8], t: &[RistrettoPoint; 3]) -> Scalar {
    let t = t.map(|t| enc(&t));
    challenge(&[msg, &member[..32], &t[0], &t[1], &member[32..], &t[2]])
}

/// Decodes a group element (canonical encodings only).
fn point(b: &[u8]) -> Result<RistrettoPoint> {
    CompressedRistretto::from_slice(b)
        .ok()
        .and_then(|p| p.decompress())
        .ok_or(Error::InvalidInput("not a ristretto255 element"))
}
fn enc(p: &RistrettoPoint) -> [u8; 32] {
    p.compress().to_bytes()
}
/// Decodes a scalar below the group order.
fn scalar(b: &[u8]) -> Result<Scalar> {
    <[u8; 32]>::try_from(b)
        .ok()
        .and_then(|b| Option::from(Scalar::from_canonical_bytes(b)))
        .ok_or(Error::InvalidInput("not a scalar below the group order"))
}
/// A uniform non-zero scalar.
fn draw(rng: &mut dyn EntropySource) -> Result<Scalar> {
    let mut b = Zeroizing::new([0u8; 64]);
    for _ in 0..100 {
        rng.fill(&mut b[..])?;
        let s = Scalar::from_bytes_mod_order_wide(&b);
        if s != Scalar::ZERO {
            return Ok(s);
        }
    }
    Err(Error::EntropyFailure(
        "the entropy source gave no usable scalar",
    ))
}
/// SHA-512(LABEL || parts) as a scalar.
fn challenge(parts: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new_with_prefix(LABEL);
    for p in parts {
        h.update(p);
    }
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
}
/// SHA-512(LABEL || "-group" || parts) as a group element of unknown logarithm.
fn to_group(parts: &[&[u8]]) -> RistrettoPoint {
    let mut h = Sha512::new_with_prefix(LABEL);
    h.update(b"-group");
    for p in parts {
        h.update(p);
    }
    RistrettoPoint::from_uniform_bytes(&h.finalize().into())
}
/// Decodes consecutive scalars; None when one is not canonical.
fn scalars(b: &[u8]) -> Option<Vec<Scalar>> {
    b.chunks(32).map(|c| scalar(c).ok()).collect()
}

fn generate(rng: &mut dyn EntropySource) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let x = [draw(rng)?, draw(rng)?];
    let mut at = [0u8; 1];
    rng.fill(&mut at)?;
    let at = usize::from(at[0]) % RING;
    let mut ring = Vec::with_capacity(ROW * RING);
    for i in 0..RING {
        for x in x {
            let k = if i == at { x } else { draw(rng)? };
            ring.extend_from_slice(&enc(&RistrettoPoint::mul_base(&k)));
        }
    }
    let mut sk = Zeroizing::new(vec![at as u8]);
    x.iter().for_each(|x| sk.extend_from_slice(&x.to_bytes()));
    sk.extend_from_slice(&ring);
    Ok((ring, sk))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let (at, x, ring, keys) = secret(sk)?;
    let n = keys.len();
    let image = base(ring, at) * x[0];
    let a = [draw(rng)?, draw(rng)?];
    let mut t = [
        RistrettoPoint::mul_base(&a[0]),
        base(ring, at) * a[0],
        RistrettoPoint::mul_base(&a[1]),
    ];
    let mut s = vec![a; n];
    let mut first = Scalar::ZERO;
    for j in 1..=n {
        let (i, last) = ((at + j) % n, (at + j - 1) % n);
        let c = round(msg, &ring[ROW * last..ROW * (last + 1)], &t);
        if i == 0 {
            first = c;
        }
        s[i] = if i == at {
            [a[0] - c * x[0], a[1] - c * x[1]]
        } else {
            [draw(rng)?, draw(rng)?]
        };
        t = [
            RistrettoPoint::mul_base(&s[i][0]) + keys[i][0] * c,
            base(ring, i) * s[i][0] + image * c,
            RistrettoPoint::mul_base(&s[i][1]) + keys[i][1] * c,
        ];
    }
    let mut sig = [enc(&image), first.to_bytes()].concat();
    s.concat()
        .iter()
        .for_each(|s| sig.extend_from_slice(&s.to_bytes()));
    Ok(sig)
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let keys = ring_of(pk)?;
    if sig.len() != 64 + 64 * keys.len() {
        return Ok(false);
    }
    let (Ok(image), Some(s)) = (point(&sig[..32]), scalars(&sig[32..])) else {
        return Ok(false);
    };
    if image == RistrettoPoint::identity() {
        return Ok(false);
    }
    let mut c = s[0];
    for (i, (key, s)) in keys.iter().zip(s[1..].chunks(2)).enumerate() {
        let t = [
            RistrettoPoint::mul_base(&s[0]) + key[0] * c,
            base(pk, i) * s[0] + image * c,
            RistrettoPoint::mul_base(&s[1]) + key[1] * c,
        ];
        c = round(msg, &pk[ROW * i..ROW * (i + 1)], &t);
    }
    Ok(c == s[0])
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
}
