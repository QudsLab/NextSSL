//! SM9 identity-based key encapsulation. The scheme steps follow the crate sm9 0.4.0 (MIT OR Apache-2.0) and the
//! standard; the big-number or group arithmetic is the crate named in algo.toml. The public key is the master public
//! key followed by the identity; key generation takes the master private key as seed and the identity as parameter
//! `id`. The arithmetic of sm9_core is not constant-time.

use nextssl_core::{
    Ciphertext, Error, Kem, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes,
    Zeroizing,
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

const SS: usize = 32;

struct Alg {
    id: Vec<u8>,
}

impl Kem for Alg {
    fn sizes(&self) -> Sizes {
        let l = |n| Some(Len::fixed(n));
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            ct: l(G1_LEN),
            ss: l(SS),
            seed: l(64),
            coins: l(64),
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

    fn encaps_from_coins(
        &self,
        pk: &PublicKey,
        coins: &Seed,
    ) -> Result<(Ciphertext, SharedSecret)> {
        PK.check("pk", pk.len())?;
        let (c, k) = encapsulate(pk.as_bytes(), reduce(coins.as_bytes())?, SS)?;
        Ok((
            Ciphertext::from_bytes(&c, Len::fixed(G1_LEN))?,
            SharedSecret::from_bytes(&k, Len::fixed(SS))?,
        ))
    }

    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret> {
        SK.check("sk", sk.len())?;
        Len::fixed(G1_LEN).check("ct", ct.len())?;
        SharedSecret::from_bytes(
            &decapsulate(sk.as_bytes(), ct.as_bytes(), SS)?,
            Len::fixed(SS),
        )
    }
}

/// Registry constructor. `id`: the identity whose key a key generation makes.
pub fn new(params: &Params) -> Result<Box<dyn Kem>> {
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

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[format!("{n}_hex")]);
            let (pk, sk) = generate(&h("seed"), &h("identity")).unwrap();
            assert_eq!((&pk, &sk[..G2_LEN]), (&h("pk"), &h("user_key")[..]));
            let (c, k) = encapsulate(&pk, reduce(&h("coins")).unwrap(), SS).unwrap();
            assert_eq!((&c, &k[..]), (&h("ct"), &h("ss")[..]));
            assert_eq!(decapsulate(&sk, &c, SS).unwrap(), k);
            assert!(decapsulate(&sk, &[0; G1_LEN], SS).is_err());
        }
    }
}
