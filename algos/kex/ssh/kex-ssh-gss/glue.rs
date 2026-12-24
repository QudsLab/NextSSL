//! SSH key exchange gss-group14-sha256. The scheme steps follow RFC 8732; the big-number or group arithmetic is the
//! crate named in algo.toml. Parameters: `v_c`, `v_s` identification strings, `i_c`, `i_s` KEXINIT payloads, `k_s` host
//! key of the server (may be empty). The result is the exchange hash followed by the keys C and D of RFC 4253, section
//! 7.2 (`derive` makes the others). The public values are mpints of the group. The GSS-API message integrity code over
//! the exchange hash is checked by the protocol above.

use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};
use num_bigint_dig::BigUint;
use sha2::{Digest, Sha256};

const SK: usize = 32;
const PK: usize = 256;
const SS: usize = 96;
type Secret = [u8; 32];
type Public = [u8; 256];

/// The 2048-bit MODP group of RFC 3526 (group 14): p = 2 q + 1; squares generate the subgroup of prime order q.
const P: [u8; 256] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D, 0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05,
    0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB,
    0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D, 0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04,
    0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2, 0xEC, 0x07, 0xA2, 0x8F,
    0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9, 0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18,
    0x39, 0x95, 0x49, 0x7C, 0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAC, 0xAA, 0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

fn power(base: &BigUint, sk: &[u8; 32]) -> Result<Zeroizing<[u8; 256]>> {
    let b = Zeroizing::new(
        base.modpow(&BigUint::from_bytes_be(sk), &BigUint::from_bytes_be(&P))
            .to_bytes_be(),
    );
    let mut out = Zeroizing::new([0u8; 256]);
    out[256 - b.len()..].copy_from_slice(&b);
    Ok(out)
}

/// Finite field Diffie-Hellman; the public value must be in `2..=p - 2`.
fn dh(sk: &[u8; 32], pk: &[u8; 256]) -> Result<Zeroizing<[u8; 256]>> {
    let y = BigUint::from_bytes_be(pk);
    if y < BigUint::from(2u8) || y > BigUint::from_bytes_be(&P) - 2u8 {
        return Err(Error::InvalidInput("the public value is out of range"));
    }
    power(&y, sk)
}

fn public(sk: &[u8; 32]) -> Result<[u8; 256]> {
    if sk.iter().all(|b| *b == 0) {
        return Err(Error::InvalidInput("the private key is zero"));
    }
    Ok(*power(&BigUint::from(2u8), sk)?)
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
        std::array::from_fn(|j| b[i * 256 + j])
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
        [&self.v_c[..], &self.v_s, &self.i_c, &self.i_s, &self.k_s]
            .iter()
            .for_each(|p| string(&mut t, p));
        [qc, qs]
            .iter()
            .for_each(|p| t.extend_from_slice(&mpint(&p[..])));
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
