//! Adapter: composite signature `id-MLDSA87-ECDSA-brainpoolP384r1-SHA512` (RFC 10073): ML-DSA-87 with libecc-ecdsa-brainpoolp384r1-sha384,
//! built on the nextssl component adapters. No primitive is implemented here; this file follows the RFC's reference
//! generator: `M' = Prefix || Label || len(ctx) || ctx || PH(M)`; ML-DSA signs `M'` with context `Label`, the other
//! half signs `M'`; keys and signatures are the concatenation of both halves. A signature is valid only if both are.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::{Digest, Sha512};

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-BP384-SHA512";
/// ML-DSA secret keys are the 32-byte seed.
const MSK: usize = 32;
const MPK: usize = 2592;
const MSIG: usize = 4627;
/// Encoded length of the second secret key, of its raw secret, of its public key and of its raw signature.
const TRAD_SK: usize = 68;
const TRAD_RAW: usize = 48;
const TRAD_PK: usize = 97;
const TRAD_SIG_RAW: usize = 96;
const PK: usize = MPK + TRAD_PK;
const SK: usize = MSK + TRAD_SK;
const SIG_MIN: usize = 4635;
const SIG_MAX: usize = 4731;
const SEED: usize = MSK + TRAD_RAW;

fn prehash(msg: &[u8]) -> Vec<u8> {
    Sha512::digest(msg).to_vec()
}

/// DER `ECPrivateKey` around the scalar, as section 4 of the RFC encodes it (fixed length for the curve).
const EC_HEAD: [u8; 7] = [0x30, 0x42, 0x02, 0x01, 0x01, 0x04, 0x30];
const EC_TAIL: [u8; 13] = [
    0xA0, 0x0B, 0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B,
];

fn trad_sk_encode(raw: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::with_capacity(TRAD_SK));
    v.extend_from_slice(&EC_HEAD);
    v.extend_from_slice(raw);
    v.extend_from_slice(&EC_TAIL);
    v
}

fn trad_sk_decode(enc: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let bad = Error::InvalidInput("the ECDSA half of the key is not the expected DER ECPrivateKey");
    let body = enc
        .strip_prefix(&EC_HEAD[..])
        .and_then(|b| b.strip_suffix(&EC_TAIL[..]))
        .ok_or(bad.clone())?;
    if body.len() != TRAD_RAW {
        return Err(bad);
    }
    Ok(Zeroizing::new(body.to_vec()))
}

/// One DER INTEGER for an unsigned big-endian number.
fn der_int(out: &mut Vec<u8>, n: &[u8]) {
    let first = n.iter().position(|&b| b != 0).unwrap_or(n.len() - 1);
    let n = &n[first..];
    let pad = usize::from(n[0] & 0x80 != 0);
    out.push(0x02);
    // at most 67 bytes: always the short length form
    out.push((n.len() + pad) as u8);
    if pad == 1 {
        out.push(0);
    }
    out.extend_from_slice(n);
}

/// `Ecdsa-Sig-Value` from the fixed-width `r || s`.
fn trad_sig_encode(raw: &[u8]) -> Vec<u8> {
    let (r, s) = raw.split_at(raw.len() / 2);
    let mut body = Vec::with_capacity(raw.len() + 8);
    der_int(&mut body, r);
    der_int(&mut body, s);
    let mut out = Vec::with_capacity(body.len() + 3);
    out.push(0x30);
    if body.len() >= 128 {
        out.push(0x81);
    }
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    out
}

/// Strict DER: anything that `trad_sig_encode` would not produce is refused.
fn trad_sig_decode(enc: &[u8]) -> Option<Vec<u8>> {
    let half = TRAD_SIG_RAW / 2;
    let rest = enc.strip_prefix(&[0x30])?;
    let (len, mut body) = match *rest.first()? {
        0x81 => (usize::from(*rest.get(1)?), rest.get(2..)?),
        n if n < 128 => (usize::from(n), rest.get(1..)?),
        _ => return None,
    };
    if body.len() != len {
        return None;
    }
    let mut raw = vec![0u8; TRAD_SIG_RAW];
    for i in 0..2 {
        if *body.first()? != 0x02 {
            return None;
        }
        let n = usize::from(*body.get(1)?);
        let mut v = body.get(2..2 + n)?;
        body = body.get(2 + n..)?;
        if v.len() > 1 && v[0] == 0 {
            v = &v[1..];
        }
        if v.is_empty() || v.len() > half {
            return None;
        }
        raw[(i + 1) * half - v.len()..(i + 1) * half].copy_from_slice(v);
    }
    // canonical form only
    (body.is_empty() && trad_sig_encode(&raw) == enc).then_some(raw)
}

fn message_representative(msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    let n =
        u8::try_from(ctx.len()).map_err(|_| Error::InvalidInput("ctx longer than 255 bytes"))?;
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(n);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&prehash(msg));
    Ok(m)
}

struct Composite {
    ml: Box<dyn Sign>,
    trad: Box<dyn Sign>,
}

impl Composite {
    fn join(
        ml: (PublicKey, PrivateKey),
        trad: (PublicKey, PrivateKey),
    ) -> Result<(PublicKey, PrivateKey)> {
        let mut pk = Vec::with_capacity(PK);
        pk.extend_from_slice(ml.0.as_bytes());
        // the libecc adapter uses x || y, the RFC the uncompressed SEC 1 point
        pk.push(4);
        pk.extend_from_slice(trad.0.as_bytes());
        let mut sk = Zeroizing::new(Vec::with_capacity(SK));
        sk.extend_from_slice(ml.1.as_bytes());
        sk.extend_from_slice(&trad_sk_encode(trad.1.as_bytes()));
        Ok((
            PublicKey::from_vec(pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }
}

impl Sign for Composite {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            sig: Some(Len::range(SIG_MIN, SIG_MAX)),
            seed: Some(Len::fixed(SEED)),
            ctx: Some(Len::range(0, 255)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        let (a, b) = seed.as_bytes().split_at(MSK);
        let a = Seed::from_bytes(a, Len::fixed(MSK))?;
        let b = Seed::from_bytes(b, Len::fixed(TRAD_RAW))?;
        Self::join(
            self.ml.keygen_from_seed(&a)?,
            self.trad.keygen_from_seed(&b)?,
        )
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        // each half draws its own key (the ECDSA half rejects out-of-range scalars)
        let ml = self.ml.keygen(rng)?;
        let trad = self.trad.keygen(rng)?;
        Self::join(ml, trad)
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        Len::fixed(SK).check("sk", sk.len())?;
        let m = message_representative(msg, ctx)?;
        let (a, b) = sk.as_bytes().split_at(MSK);
        let a = PrivateKey::from_bytes(a, Len::fixed(MSK))?;
        let raw = trad_sk_decode(b)?;
        let b = PrivateKey::from_bytes(&raw, Len::fixed(TRAD_RAW))?;
        let s1 = self.ml.sign(&a, &m, LABEL, rng)?;
        let s2 = self.trad.sign(&b, &m, b"", rng)?;
        let mut out = Vec::with_capacity(SIG_MAX);
        out.extend_from_slice(s1.as_bytes());
        out.extend_from_slice(&trad_sig_encode(s2.as_bytes()));
        Signature::from_vec(out, Len::range(SIG_MIN, SIG_MAX))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        Len::fixed(PK).check("pk", pk.len())?;
        Len::range(SIG_MIN, SIG_MAX).check("sig", sig.len())?;
        let m = message_representative(msg, ctx)?;
        let (a, b) = pk.as_bytes().split_at(MPK);
        let a = PublicKey::from_bytes(a, Len::fixed(MPK))?;
        let b = b.strip_prefix(&[4]).ok_or(Error::InvalidInput(
            "the ECDSA half of the key is not an uncompressed point",
        ))?;
        let b = PublicKey::from_bytes(b, Len::fixed(TRAD_PK - 1))?;
        let (s1, s2) = sig.as_bytes().split_at(MSIG);
        let s1 = Signature::from_vec(s1.to_vec(), Len::fixed(MSIG))?;
        let Some(raw) = trad_sig_decode(s2) else {
            return Ok(false);
        };
        let s2 = Signature::from_vec(raw, Len::fixed(TRAD_SIG_RAW))?;
        let first = self.ml.verify(&a, &m, LABEL, &s1)?;
        let second = self.trad.verify(&b, &m, b"", &s2)?;
        Ok(first && second)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(Composite {
        ml: nextssl_algo_ml_dsa_87::new(&Params::new())?,
        trad: nextssl_algo_libecc_ecdsa_brainpoolp384r1_sha384::new(&Params::new())?,
    }))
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

    /// The published signatures verify, and the published private key makes signatures that the published public key accepts.
    #[test]
    fn rfc_10073_vectors() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let g = new(&Params::new()).unwrap();
        let sk = unhex(&j["sk_hex"]);
        let sk = PrivateKey::from_bytes(&sk, Len::fixed(sk.len())).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let pk = unhex(&v["pk_hex"]);
            let pk = PublicKey::from_bytes(&pk, Len::fixed(pk.len())).unwrap();
            let (msg, ctx, sig) = (
                unhex(&v["msg_hex"]),
                unhex(&v["ctx_hex"]),
                unhex(&v["sig_hex"]),
            );
            let of = |s: &[u8]| Signature::from_vec(s.to_vec(), Len::fixed(s.len())).unwrap();
            assert!(g.verify(&pk, &msg, &ctx, &of(&sig)).unwrap());
            assert!(!g.verify(&pk, b"other", &ctx, &of(&sig)).unwrap());
            assert!(!g.verify(&pk, &msg, b"other", &of(&sig)).unwrap());
            // damage to either half is noticed
            for at in [5, MSIG + 20] {
                let mut bad = sig.clone();
                bad[at] ^= 1;
                assert!(!g.verify(&pk, &msg, &ctx, &of(&bad)).unwrap());
            }
            let mut rng = nextssl_core::testing::FixedEntropy::new(&[7; 4096]);
            let own = g.sign(&sk, &msg, &ctx, &mut rng).unwrap();
            assert!(g.verify(&pk, &msg, &ctx, &own).unwrap());
        }
    }
}
