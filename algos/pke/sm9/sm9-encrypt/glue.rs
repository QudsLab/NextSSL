//! SM9 identity-based encryption with the KDF stream cipher. The scheme steps follow the crate sm9 0.4.0 (MIT OR
//! Apache-2.0) and the standard; the big-number or group arithmetic is the crate named in algo.toml. The public key is
//! the master public key followed by the identity; key generation takes the master private key as seed and the identity
//! as parameter `id`. The arithmetic of sm9_core is not constant-time.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use sm3::{Digest, Sm3};
use sm9_core::{fast_pairing, Fr, Group, G1, G2};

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

fn kdf(parts: &[&[u8]], n: usize) -> Zeroizing<Vec<u8>> {
    let z = Zeroizing::new(parts.concat());
    let mut out = Zeroizing::new(Vec::with_capacity(n + 32));
    for i in 1u32.. {
        if out.len() >= n {
            break;
        }
        out.extend_from_slice(&sm3(&[&z, &i.to_be_bytes()]));
    }
    out.truncate(n);
    out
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

/// Function identifier of encryption keys.
const HID: u8 = 3;
const PK: Len = Len::range(G1_LEN + 1, G1_LEN + 8192);
const SK: Len = Len::range(G2_LEN + G1_LEN + 1, G2_LEN + G1_LEN + 8192);

/// Master public key || identity, user key || master public key || identity.
fn generate(seed: &[u8], id: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let master = reduce(seed)?;
    let key = Zeroizing::new((G2::one() * user(&master, id)?).to_slice().to_vec());
    let pk = [&(G1::one() * master).to_slice()[..], id].concat();
    let sk = Zeroizing::new([&key[..], &pk].concat());
    Ok((pk, sk))
}

/// The encapsulated point C and a key of `n` bytes.
fn encapsulate(pk: &[u8], r: Fr, n: usize) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let (master, id) = pk.split_at(G1_LEN);
    let master = g1(master)?;
    let q = G1::one() * number(1, &[id, &[HID]])? + master;
    if q.is_zero() {
        return Err(Error::InvalidInput(
            "the master key is not usable for this identity",
        ));
    }
    let c = (q * r).to_slice();
    let w = Zeroizing::new(fast_pairing(master, G2::one()).pow(r).to_slice().to_vec());
    Ok((c.to_vec(), kdf(&[&c, &w, id], n)))
}

fn decapsulate(sk: &[u8], c: &[u8], n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let point = g1(c)?;
    let w = Zeroizing::new(fast_pairing(point, g2(&sk[..G2_LEN])?).to_slice().to_vec());
    Ok(kdf(&[c, &w, &sk[G2_LEN + G1_LEN..]], n))
}

const OVERHEAD: usize = G1_LEN + 32;
/// Largest message.
const MAX: usize = 1 << 20;

fn seal(pk: &[u8], pt: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
    nextssl_core::check_len("pt", pt.len(), 1, MAX)?;
    loop {
        let (c1, k) = encapsulate(pk, random(rng)?, pt.len() + 32)?;
        let (k1, k2) = k.split_at(pt.len());
        // the standard asks for another random number when K1 is 0
        if k1.iter().any(|b| *b != 0) {
            let c2: Vec<u8> = pt.iter().zip(k1).map(|(a, b)| a ^ b).collect();
            return Ok([&c1[..], &sm3(&[&c2, k2]), &c2].concat());
        }
    }
}

fn open(sk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    nextssl_core::check_len("ct", ct.len(), OVERHEAD + 1, OVERHEAD + MAX)?;
    let (c1, c2) = (&ct[..G1_LEN], &ct[OVERHEAD..]);
    let k = decapsulate(sk, c1, c2.len() + 32).map_err(|_| Error::AuthenticationFailed)?;
    let (k1, k2) = k.split_at(c2.len());
    if !nextssl_core::ct_eq(&sm3(&[c2, k2]), &ct[G1_LEN..OVERHEAD]) || k1.iter().all(|b| *b == 0) {
        return Err(Error::AuthenticationFailed);
    }
    Ok(Zeroizing::new(
        c2.iter().zip(k1).map(|(a, b)| a ^ b).collect(),
    ))
}

struct Alg {
    id: Vec<u8>,
}

impl Pke for Alg {
    fn sizes(&self) -> Sizes {
        let l = Some(Len::fixed(0));
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            ct: Some(Len::range(OVERHEAD + 1, OVERHEAD + MAX)),
            out: Some(Len::range(1, MAX)),
            ctx: l,
            ..Sizes::NONE
        }
    }

    /// Makes a new master key for one identity.
    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let mut seed = Zeroizing::new([0u8; 64]);
        rng.fill(&mut seed[..])?;
        let (pk, sk) = generate(&seed[..], &self.id)?;
        Ok((
            PublicKey::from_bytes(&pk, PK)?,
            PrivateKey::from_bytes(&sk, SK)?,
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
        Len::fixed(0).check("label", label.len())?;
        seal(pk.as_bytes(), pt, rng)
    }

    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        SK.check("sk", sk.len())?;
        Len::fixed(0).check("label", label.len())?;
        open(sk.as_bytes(), ct)
    }
}

/// Registry constructor. `id`: the identity whose key a key generation makes.
pub fn new(params: &Params) -> Result<Box<dyn Pke>> {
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
            let ct = seal(&pk, &h("pt"), &mut Fixed(h("r"))).unwrap();
            assert_eq!(ct, h("ct"));
            assert_eq!(open(&sk, &ct).unwrap()[..], h("pt"));
            for i in 0..ct.len() {
                let mut c = ct.clone();
                c[i] ^= 1;
                assert!(open(&sk, &c).is_err());
            }
        }
    }
}
