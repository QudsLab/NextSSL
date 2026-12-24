//! SM9 identity-based signature. The scheme steps follow the crate sm9 0.4.0 (MIT OR Apache-2.0) and the standard; the
//! big-number or group arithmetic is the crate named in algo.toml. The public key is the master public key followed by
//! the identity; key generation takes the master private key as seed and the identity as parameter `id`. The arithmetic
//! of sm9_core is not constant-time.

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sm3::{Digest, Sm3};
use sm9_core::{fast_pairing, Fr, Group, Gt, G1, G2};

/// Length of a point of the first and of the second group.
const G1_LEN: usize = 64;
const G2_LEN: usize = 128;

fn sm3(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sm3::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// The hash functions H1 (`n` = 1) and H2 (`n` = 2) into 1..N-1.
fn number(n: u8, parts: &[&[u8]]) -> Result<Fr> {
    let z = Zeroizing::new(parts.concat());
    let h = Zeroizing::new(
        [
            sm3(&[&[n], &z, &[0, 0, 0, 1]]),
            sm3(&[&[n], &z, &[0, 0, 0, 2]]),
        ]
        .concat(),
    );
    Fr::from_hash(&h[..40]).ok_or(Error::Backend("hash to a number"))
}

/// A number from 64 bytes; 0 is refused.
fn reduce(b: &[u8]) -> Result<Fr> {
    Len::fixed(64).check("seed", b.len())?;
    let r = Fr::interpret(&std::array::from_fn(|i| b[i]));
    if r.is_zero() {
        return Err(Error::InvalidInput("the random number is 0"));
    }
    Ok(r)
}

fn random(rng: &mut dyn EntropySource) -> Result<Fr> {
    let mut b = Zeroizing::new([0u8; 64]);
    rng.fill(&mut b[..])?;
    reduce(&b[..])
}

fn g1(b: &[u8]) -> Result<G1> {
    G1::from_slice(b).map_err(|_| Error::InvalidInput("not a point of the first group"))
}

fn g2(b: &[u8]) -> Result<G2> {
    G2::from_slice(b).map_err(|_| Error::InvalidInput("not a point of the second group"))
}

/// The factor ks / (H1(id || hid) + ks) of a user key.
fn user(master: &Fr, id: &[u8]) -> Result<Fr> {
    let t = number(1, &[id, &[HID]])? + *master;
    Ok(*master
        * t.inverse().ok_or(Error::InvalidInput(
            "the master key must be changed for this identity",
        ))?)
}

/// Function identifier of signature keys.
const HID: u8 = 1;
const PK: Len = Len::range(G2_LEN + 1, G2_LEN + 8192);
const SK: Len = Len::range(G1_LEN + G2_LEN + 1, G1_LEN + G2_LEN + 8192);
const SIG: usize = 32 + G1_LEN;

/// Master public key || identity, user key || master public key || identity.
fn generate(seed: &[u8], id: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let master = reduce(seed)?;
    let key = Zeroizing::new((G1::one() * user(&master, id)?).to_slice().to_vec());
    let pk = [&(G2::one() * master).to_slice()[..], id].concat();
    let sk = Zeroizing::new([&key[..], &pk].concat());
    Ok((pk, sk))
}

fn sign(sk: &[u8], msg: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    let (key, master) = (g1(&sk[..G1_LEN])?, g2(&sk[G1_LEN..G1_LEN + G2_LEN])?);
    let g = fast_pairing(G1::one(), master);
    loop {
        let r = random(rng)?;
        let h = number(2, &[msg, &g.pow(r).to_slice()])?;
        let l = r - h;
        if !l.is_zero() {
            return Ok([&h.to_slice()[..], &(key * l).to_slice()].concat());
        }
    }
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool> {
    let (master, id) = pk.split_at(G2_LEN);
    let master = g2(master)?;
    // h must be in 1..N-1 and S a point of the group
    let h = match Fr::from_slice(&sig[..32]) {
        Some(h) if !h.is_zero() && h.to_slice() == sig[..32] => h,
        _ => return Ok(false),
    };
    let Ok(s) = G1::from_slice(&sig[32..]) else {
        return Ok(false);
    };
    let p = G2::one() * number(1, &[id, &[HID]])? + master;
    if p.is_zero() || s.is_zero() {
        return Ok(false);
    }
    let w: Gt = fast_pairing(s, p) * fast_pairing(G1::one(), master).pow(h);
    Ok(number(2, &[msg, &w.to_slice()])? == h)
}

struct Alg {
    id: Vec<u8>,
}

impl Sign for Alg {
    fn sizes(&self) -> Sizes {
        let l = |n| Some(Len::fixed(n));
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            sig: l(SIG),
            seed: l(64),
            ctx: l(0),
            ..Sizes::NONE
        }
    }

    /// The seed is the master private key; both keys carry the identity.
    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        let (pk, sk) = generate(seed.as_bytes(), &self.id)?;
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
        SK.check("sk", sk.as_bytes().len())?;
        Len::fixed(0).check("ctx", ctx.len())?;
        Signature::from_bytes(&sign(sk.as_bytes(), msg, rng)?, Len::fixed(SIG))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        PK.check("pk", pk.as_bytes().len())?;
        Len::fixed(0).check("ctx", ctx.len())?;
        Len::fixed(SIG).check("sig", sig.as_bytes().len())?;
        verify(pk.as_bytes(), msg, sig.as_bytes())
    }
}

/// Registry constructor. `id`: the identity whose key a key generation makes.
pub fn new(params: &Params) -> Result<Box<dyn Sign>> {
    let id = params.opt_bytes("id")?.unwrap_or(b"user").to_vec();
    nextssl_core::check_len("id", id.len(), 1, 8192)?;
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

    struct Fixed(Vec<u8>);

    impl EntropySource for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            out.copy_from_slice(&self.0);
            Ok(())
        }
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[format!("{n}_hex")]);
            let (pk, sk) = generate(&h("seed"), &h("identity")).unwrap();
            assert_eq!(sk[..G1_LEN], h("user_key"));
            let sig = sign(&sk, &h("msg"), &mut Fixed(h("r"))).unwrap();
            assert_eq!(sig, h("sig"));
            assert!(verify(&pk, &h("msg"), &sig).unwrap());
            for i in 0..SIG {
                let mut s = sig.clone();
                s[i] ^= 1;
                assert!(!verify(&pk, &h("msg"), &s).unwrap());
            }
            assert!(!verify(&[&pk[..], b"x"].concat(), &h("msg"), &sig).unwrap());
            assert!(!verify(&pk, b"other", &sig).unwrap());
        }
    }
}
