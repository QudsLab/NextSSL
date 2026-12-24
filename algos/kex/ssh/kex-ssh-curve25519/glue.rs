//! SSH key exchange curve25519-sha256. The scheme steps follow RFC 8731; the big-number or group arithmetic is the
//! crate named in algo.toml. Parameters: `v_c`, `v_s` identification strings, `i_c`, `i_s` KEXINIT payloads, `k_s` host
//! key of the server. The result is the exchange hash followed by the keys C and D of RFC 4253, section 7.2 (`derive`
//! makes the others). The host key signature over the exchange hash is checked by the protocol above.

use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

const SK: usize = 32;
const PK: usize = 32;
const SS: usize = 96;
type Secret = [u8; 32];
type Public = [u8; 32];

/// X25519; a low-order point is an error.
fn dh(sk: &[u8; 32], pk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let s = StaticSecret::from(*sk).diffie_hellman(&XPublic::from(*pk));
    if !s.was_contributory() {
        return Err(Error::InvalidInput("low-order point"));
    }
    Ok(Zeroizing::new(s.to_bytes()))
}

fn public(sk: &[u8; 32]) -> Result<[u8; 32]> {
    Ok(XPublic::from(&StaticSecret::from(*sk)).to_bytes())
}

/// The private keys of one side: ephemeral key.
type Secrets = Zeroizing<[Secret; 1]>;
type Publics = [Public; 1];

fn secrets(b: &[u8]) -> Result<Secrets> {
    Len::fixed(SK).check("sk", b.len())?;
    Ok(Zeroizing::new(std::array::from_fn(|i| {
        std::array::from_fn(|j| b[i * 32 + j])
    })))
}

fn publics(b: &[u8]) -> Result<Publics> {
    Len::fixed(PK).check("pk", b.len())?;
    Ok(std::array::from_fn(|i| {
        std::array::from_fn(|j| b[i * 32 + j])
    }))
}

/// Output size of the hash.
const HASH: usize = 32;

fn string(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

/// The secret as mpint of RFC 4251.
fn mpint(k: &[u8]) -> Zeroizing<Vec<u8>> {
    let k = &k[k.iter().take_while(|b| **b == 0).count()..];
    let mut n = Zeroizing::new(Vec::with_capacity(k.len() + 1));
    if k.first().is_some_and(|b| b & 128 != 0) {
        n.push(0);
    }
    n.extend_from_slice(k);
    let mut out = Zeroizing::new(Vec::with_capacity(k.len() + 5));
    string(&mut out, &n);
    out
}

/// A key of RFC 4253, section 7.2: `letter` is `A` to `F`, the session id is the exchange hash of the first exchange.
pub fn derive(
    secret: &[u8],
    hash: &[u8],
    letter: u8,
    session: &[u8],
    n: usize,
) -> Zeroizing<Vec<u8>> {
    let k = mpint(secret);
    let mut out =
        Zeroizing::new(Sha256::digest([&k[..], hash, &[letter], session].concat()).to_vec());
    while out.len() < n {
        let next = Sha256::digest([&k[..], hash, &out[..]].concat());
        out.extend_from_slice(&next);
    }
    out.truncate(n);
    out
}

impl Alg {
    /// The exchange hash, then the keys C (client to server) and D (server to client).
    fn exchange(&self, sk: &Secrets, pk: &Publics) -> Result<Zeroizing<Vec<u8>>> {
        let own = public(&sk[0])?;
        let (qc, qs) = if self.first {
            (&own, &pk[0])
        } else {
            (&pk[0], &own)
        };
        let k = dh(&sk[0], &pk[0])?;
        let mut t = Zeroizing::new(Vec::new());
        [
            &self.v_c[..],
            &self.v_s,
            &self.i_c,
            &self.i_s,
            &self.k_s,
            qc,
            qs,
        ]
        .iter()
        .for_each(|p| string(&mut t, p));
        t.extend_from_slice(&mpint(&k[..]));
        let h = Sha256::digest(&t[..]);
        Ok(Zeroizing::new(
            [
                &h[..],
                &derive(&k[..], &h, b'C', &h, HASH),
                &derive(&k[..], &h, b'D', &h, HASH),
            ]
            .concat(),
        ))
    }
}

struct Alg {
    first: bool,
    v_c: Vec<u8>,
    v_s: Vec<u8>,
    i_c: Vec<u8>,
    i_s: Vec<u8>,
    k_s: Vec<u8>,
}

impl Kex for Alg {
    fn sizes(&self) -> Sizes {
        let l = Some(Len::fixed(SK));
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: l,
            seed: l,
            ss: Some(Len::fixed(SS)),
            ..Sizes::NONE
        }
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SK).check("seed", seed.len())?;
        let mut pk = Vec::with_capacity(PK);
        for s in secrets(seed.as_bytes())?.iter() {
            pk.extend_from_slice(&public(s)?);
        }
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(seed.as_bytes(), Len::fixed(SK))?,
        ))
    }

    fn agree(&self, sk: &PrivateKey, peer: &PublicKey) -> Result<SharedSecret> {
        let out = self.exchange(&secrets(sk.as_bytes())?, &publics(peer.as_bytes())?)?;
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
    let v_c = params.opt_bytes("v_c")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("v_c", v_c.len(), 0, 1048576)?;
    let v_s = params.opt_bytes("v_s")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("v_s", v_s.len(), 0, 1048576)?;
    let i_c = params.opt_bytes("i_c")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("i_c", i_c.len(), 0, 1048576)?;
    let i_s = params.opt_bytes("i_s")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("i_s", i_s.len(), 0, 1048576)?;
    let k_s = params.opt_bytes("k_s")?.unwrap_or_default().to_vec();
    nextssl_core::check_len("k_s", k_s.len(), 0, 1048576)?;
    Ok(Box::new(Alg {
        first,
        v_c,
        v_s,
        i_c,
        i_s,
        k_s,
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
            let (a, b) = (
                secrets(&h("client_sk")).unwrap(),
                secrets(&h("server_sk")).unwrap(),
            );
            let all = |s: &Secrets| -> Publics { std::array::from_fn(|i| public(&s[i]).unwrap()) };
            let (c, s) = (
                Alg {
                    first: true,
                    v_c: h("v_c"),
                    v_s: h("v_s"),
                    i_c: h("i_c"),
                    i_s: h("i_s"),
                    k_s: h("k_s"),
                },
                Alg {
                    first: false,
                    v_c: h("v_c"),
                    v_s: h("v_s"),
                    i_c: h("i_c"),
                    i_s: h("i_s"),
                    k_s: h("k_s"),
                },
            );
            assert_eq!(
                c.exchange(&a, &all(&b)).unwrap()[..],
                h("ss"),
                "{}",
                v["id"]
            );
            assert_eq!(
                s.exchange(&b, &all(&a)).unwrap()[..],
                h("ss"),
                "{}",
                v["id"]
            );
            assert_eq!(
                derive(b"k", b"h", 65, b"s", 200)[..HASH],
                derive(b"k", b"h", 65, b"s", HASH)[..]
            );
        }
    }
}
