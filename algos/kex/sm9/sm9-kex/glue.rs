//! SM9 identity-based key exchange with key confirmation. The scheme steps follow the crate sm9 0.4.0 (MIT OR
//! Apache-2.0) and the standard; the big-number or group arithmetic is the crate named in algo.toml. `hid` is the
//! function identifier: 2 in the text of the standard and in GmSSL (default), 3 in the printed example of GM/T
//! 0044.5-2016. The parameters are the role, both identities, the master public key and the own user key (from the
//! function `extract` of the key generation centre). The shared secret is the 16-byte key, the tag S_B of the responder
//! and the tag S_A of the initiator; send the own tag and compare that of the peer. The arithmetic of sm9_core is not
//! constant-time.

use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};
use sm3::{Digest, Sm3};
use sm9_core::{fast_pairing, Fr, Group, Gt, G1, G2};

/// Length of a point of the first and of the second group.
const G1_LEN: usize = 64;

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
fn user(master: &Fr, id: &[u8], hid: u8) -> Result<Fr> {
    let t = number(1, &[id, &[hid]])? + *master;
    Ok(*master
        * t.inverse().ok_or(Error::InvalidInput(
            "the master key must be changed for this identity",
        ))?)
}

/// The key, the tag S_B of the responder and the tag S_A of the initiator.
const SS: usize = 16 + 32 + 32;

/// The keys of a user, made by the key generation centre: user key and master public key.
pub fn extract(master: &[u8], id: &[u8], hid: u8) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let master = reduce(master)?;
    let key = Zeroizing::new((G2::one() * user(&master, id, hid)?).to_slice().to_vec());
    Ok((key, (G1::one() * master).to_slice().to_vec()))
}

struct Alg {
    first: bool,
    hid: u8,
    id: Vec<u8>,
    peer_id: Vec<u8>,
    master_public: G1,
    user_key: Zeroizing<Vec<u8>>,
}

impl Alg {
    /// The message of the owner of `r` to the user `to`.
    fn message(&self, r: Fr, to: &[u8]) -> Result<[u8; G1_LEN]> {
        let q = G1::one() * number(1, &[to, &[self.hid]])? + self.master_public;
        if q.is_zero() {
            return Err(Error::InvalidInput(
                "the master key is not usable for this identity",
            ));
        }
        Ok((q * r).to_slice())
    }
}

impl Kex for Alg {
    fn sizes(&self) -> Sizes {
        let l = |n| Some(Len::fixed(n));
        Sizes {
            pk: l(G1_LEN),
            sk: l(32),
            ss: l(SS),
            seed: l(64),
            ..Sizes::NONE
        }
    }

    /// The ephemeral number and the point for the peer.
    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        let r = reduce(seed.as_bytes())?;
        let pk = PublicKey::from_bytes(&self.message(r, &self.peer_id)?, Len::fixed(G1_LEN))?;
        Ok((pk, PrivateKey::from_bytes(&r.to_slice(), Len::fixed(32))?))
    }

    fn agree(&self, sk: &PrivateKey, peer: &PublicKey) -> Result<SharedSecret> {
        Len::fixed(32).check("sk", sk.len())?;
        Len::fixed(G1_LEN).check("pk", peer.len())?;
        let r = Fr::from_slice(sk.as_bytes())
            .filter(|r| !r.is_zero())
            .ok_or(Error::InvalidInput("not a private number"))?;
        let (own, theirs) = (self.message(r, &self.peer_id)?, g1(peer.as_bytes())?);
        let mine = fast_pairing(self.master_public, G2::one()).pow(r);
        let other = fast_pairing(theirs, g2(&self.user_key)?);
        let bytes = |g: Gt| Zeroizing::new(g.to_slice().to_vec());
        let both = bytes(other.pow(r));
        let (mine, other) = (bytes(mine), bytes(other));
        // names, messages and pairing values in the order of the roles
        let (a, b) = (
            (&self.id, &own[..], &mine),
            (&self.peer_id, peer.as_bytes(), &other),
        );
        let (a, b) = if self.first { (a, b) } else { (b, a) };
        let key = kdf(&[a.0, b.0, a.1, b.1, a.2, b.2, &both], 16);
        let inner = sm3(&[b.2, &both, a.0, b.0, a.1, b.1]);
        let tag = |n: u8| sm3(&[&[n], a.2, &inner]);
        let out = Zeroizing::new([&key[..], &tag(0x82), &tag(0x83)].concat());
        SharedSecret::from_bytes(&out, Len::fixed(SS))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Kex>> {
    let first = match params.opt_str("role")?.unwrap_or("client") {
        "client" => true,
        "server" => false,
        _ => return Err(Error::InvalidInput("role must be client or server")),
    };
    let id = params
        .opt_bytes("id")?
        .ok_or(Error::InvalidInput("the parameter id is missing"))?
        .to_vec();
    nextssl_core::check_len("id", id.len(), 1, 8192)?;
    let peer_id = params
        .opt_bytes("peer_id")?
        .ok_or(Error::InvalidInput("the parameter peer_id is missing"))?
        .to_vec();
    nextssl_core::check_len("peer_id", peer_id.len(), 1, 8192)?;
    let master_public = params
        .opt_bytes("master_public")?
        .ok_or(Error::InvalidInput(
            "the parameter master_public is missing",
        ))?
        .to_vec();
    nextssl_core::check_len("master_public", master_public.len(), 64, 64)?;
    let user_key = params
        .opt_bytes("user_key")?
        .ok_or(Error::InvalidInput("the parameter user_key is missing"))?
        .to_vec();
    nextssl_core::check_len("user_key", user_key.len(), 128, 128)?;
    let hid = match params.opt_u32("hid")?.unwrap_or(2) {
        2 => 2,
        3 => 3,
        _ => return Err(Error::InvalidInput("hid must be 2 or 3")),
    };
    let (master_public, user_key) = (g1(&master_public)?, Zeroizing::new(user_key));
    g2(&user_key)?;
    Ok(Box::new(Alg {
        first,
        hid,
        id,
        peer_id,
        master_public,
        user_key,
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

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[format!("{n}_hex")]);
            let side = |n: &str| {
                let mut p = Params::new();
                for (k, v) in v[n].as_object().unwrap() {
                    let _ = match k.strip_suffix("_hex") {
                        Some(k) => p.set(k, nextssl_core::Value::Bytes(unhex(v))),
                        None if v.is_u64() => {
                            p.set(k, nextssl_core::Value::U32(v.as_u64().unwrap() as u32))
                        }
                        None => p.set(k, nextssl_core::Value::Str(v.as_str().unwrap().into())),
                    };
                }
                new(&p).unwrap()
            };
            for (id, n) in [(&b"Alice"[..], "params_a"), (b"Bob", "params_b")] {
                let (key, master) = extract(&h("master"), id, 3).unwrap();
                assert_eq!(key[..], unhex(&v[n]["user_key_hex"]));
                assert_eq!(master, unhex(&v[n]["master_public_hex"]));
            }
            let seed =
                |n: &str| Seed::from_bytes(&[vec![0; 32], h(n)].concat(), Len::fixed(64)).unwrap();
            let (a, b) = (side("params_a"), side("params_b"));
            let (pa, sa) = a.keypair_from_seed(&seed("r_a")).unwrap();
            let (pb, sb) = b.keypair_from_seed(&seed("r_b")).unwrap();
            assert_eq!(
                (pa.as_bytes(), pb.as_bytes()),
                (&h("msg_a")[..], &h("msg_b")[..])
            );
            assert_eq!(a.agree(&sa, &pb).unwrap().as_bytes(), h("ss"));
            assert_eq!(b.agree(&sb, &pa).unwrap().as_bytes(), h("ss"));
            assert_ne!(a.agree(&sa, &pa).unwrap().as_bytes(), h("ss"));
            // the user keys of the GmSSL test, made with the identifier 2 of the standard text
            assert_eq!(
                extract(&h("master"), b"Alice", 2).unwrap().0[..],
                h("gmssl_hid2_alice")
            );
            assert_eq!(
                extract(&h("master"), b"Bob", 2).unwrap().0[..],
                h("gmssl_hid2_bob")
            );
        }
    }
}
