//! EAP-EKE: Diffie-Hellman EKE over group 14 with AES-128-CBC and HMAC-SHA-256. The scheme steps follow the RFC; the
//! big-number or group arithmetic is the crate named in algo.toml. DHGROUP_EKE_14, ENCR_AES128_CBC, PRF_HMAC_SHA2_256,
//! MAC_HMAC_SHA2_256. The initiator is the EAP server; the messages have no EAP headers, and the context stands for the
//! identity messages in the authenticated transcript. The shared secret is the MSK.

use aes::Aes128;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use hmac::{Hmac, KeyInit, Mac};
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use sha2::Sha256;

/// Length of the shared secret.
const SS: usize = 64;
const PW: Len = Len::range(1, 1024);
const CONTEXT: usize = 1024;

type Num = BoxedMontyForm;

/// Numbers modulo an odd modulus, with constant-time arithmetic.
#[derive(Clone)]
struct Ring {
    params: BoxedMontyParams,
    len: usize,
}

impl Ring {
    fn new(modulus: &[u8]) -> Result<Ring> {
        let m = Odd::new(BoxedUint::from_be_slice_vartime(modulus));
        let m = Option::from(m).ok_or(Error::Backend("even modulus"))?;
        Ok(Ring {
            params: BoxedMontyParams::new(m),
            len: modulus.len(),
        })
    }

    fn uint(&self, b: &[u8]) -> BoxedUint {
        BoxedUint::from_be_slice_truncated(b, self.params.bits_precision())
    }

    /// A big-endian byte string of any length modulo the modulus.
    fn num(&self, b: &[u8]) -> Num {
        let shift = Num::new(self.uint(&[1, 0, 0, 0, 0, 0, 0, 0, 0]), &self.params);
        b.rchunks(8).rev().fold(Num::zero(&self.params), |v, c| {
            v * &shift + Num::new(self.uint(c), &self.params)
        })
    }

    /// Big-endian with the length of the modulus.
    fn bytes(&self, n: &Num) -> Zeroizing<Vec<u8>> {
        let b = Zeroizing::new(n.retrieve().to_be_bytes().to_vec());
        Zeroizing::new(b[b.len() - self.len..].to_vec())
    }

    fn pow(&self, n: &Num, e: &[u8]) -> Num {
        n.pow(&BoxedUint::from_be_slice_vartime(e))
    }
}

/// The 2048-bit prime of group 14 (RFC 3526). 11 generates the whole multiplicative group, so an encrypted public
/// value cannot be told from a random one with a wrong password.
const P: &[u8] = &[
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc9, 0x0f, 0xda, 0xa2, 0x21, 0x68, 0xc2, 0x34,
    0xc4, 0xc6, 0x62, 0x8b, 0x80, 0xdc, 0x1c, 0xd1, 0x29, 0x02, 0x4e, 0x08, 0x8a, 0x67, 0xcc, 0x74,
    0x02, 0x0b, 0xbe, 0xa6, 0x3b, 0x13, 0x9b, 0x22, 0x51, 0x4a, 0x08, 0x79, 0x8e, 0x34, 0x04, 0xdd,
    0xef, 0x95, 0x19, 0xb3, 0xcd, 0x3a, 0x43, 0x1b, 0x30, 0x2b, 0x0a, 0x6d, 0xf2, 0x5f, 0x14, 0x37,
    0x4f, 0xe1, 0x35, 0x6d, 0x6d, 0x51, 0xc2, 0x45, 0xe4, 0x85, 0xb5, 0x76, 0x62, 0x5e, 0x7e, 0xc6,
    0xf4, 0x4c, 0x42, 0xe9, 0xa6, 0x37, 0xed, 0x6b, 0x0b, 0xff, 0x5c, 0xb6, 0xf4, 0x06, 0xb7, 0xed,
    0xee, 0x38, 0x6b, 0xfb, 0x5a, 0x89, 0x9f, 0xa5, 0xae, 0x9f, 0x24, 0x11, 0x7c, 0x4b, 0x1f, 0xe6,
    0x49, 0x28, 0x66, 0x51, 0xec, 0xe4, 0x5b, 0x3d, 0xc2, 0x00, 0x7c, 0xb8, 0xa1, 0x63, 0xbf, 0x05,
    0x98, 0xda, 0x48, 0x36, 0x1c, 0x55, 0xd3, 0x9a, 0x69, 0x16, 0x3f, 0xa8, 0xfd, 0x24, 0xcf, 0x5f,
    0x83, 0x65, 0x5d, 0x23, 0xdc, 0xa3, 0xad, 0x96, 0x1c, 0x62, 0xf3, 0x56, 0x20, 0x85, 0x52, 0xbb,
    0x9e, 0xd5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6d, 0x67, 0x0c, 0x35, 0x4e, 0x4a, 0xbc, 0x98, 0x04,
    0xf1, 0x74, 0x6c, 0x08, 0xca, 0x18, 0x21, 0x7c, 0x32, 0x90, 0x5e, 0x46, 0x2e, 0x36, 0xce, 0x3b,
    0xe3, 0x9e, 0x77, 0x2c, 0x18, 0x0e, 0x86, 0x03, 0x9b, 0x27, 0x83, 0xa2, 0xec, 0x07, 0xa2, 0x8f,
    0xb5, 0xc5, 0x5d, 0xf0, 0x6f, 0x4c, 0x52, 0xc9, 0xde, 0x2b, 0xcb, 0xf6, 0x95, 0x58, 0x17, 0x18,
    0x39, 0x95, 0x49, 0x7c, 0xea, 0x95, 0x6a, 0xe5, 0x15, 0xd2, 0x26, 0x18, 0x98, 0xfa, 0x05, 0x10,
    0x15, 0x72, 0x8e, 0x5a, 0x8a, 0xac, 0xaa, 0x68, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];
const G: u8 = 11;
const LEN: usize = 256;

type Enc = cbc::Encryptor<Aes128>;
type Dec = cbc::Decryptor<Aes128>;

/// AES-128-CBC of whole blocks.
fn encrypt(k: &[u8], iv: &[u8], m: &[u8]) -> Result<Vec<u8>> {
    let c = Enc::new_from_slices(&k[..16], iv).map_err(|_| Error::Backend("aes"))?;
    Ok(c.encrypt_padded_vec::<NoPadding>(m))
}

fn decrypt(k: &[u8], iv: &[u8], c: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let d = Dec::new_from_slices(&k[..16], iv).map_err(|_| Error::Backend("aes"))?;
    d.decrypt_padded_vec::<NoPadding>(c)
        .map(Zeroizing::new)
        .map_err(|_| Error::ProtocolAborted("malformed message"))
}

/// A public value, not 0, 1 or -1.
fn public(p: &Ring, b: &[u8]) -> Result<Num> {
    let (v, one) = (p.num(b), Num::one(&p.params));
    if b >= P || v == Num::zero(&p.params) || v == one || v == -one {
        // also the usual sign of a wrong password in this case
        return Err(Error::ProtocolAborted("invalid public value"));
    }
    Ok(v)
}

fn draw<const N: usize>(rng: &mut dyn EntropySource) -> Result<Zeroizing<[u8; N]>> {
    let mut b = Zeroizing::new([0u8; N]);
    rng.fill(&mut b[..])?;
    Ok(b)
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>> {
    let mut m =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| Error::Backend("hmac"))?;
    parts.iter().for_each(|p| m.update(p));
    Ok(Zeroizing::new(m.finalize().into_bytes().to_vec()))
}

/// prf+ of RFC 6124, section 6.1.
fn expand(k: &[u8], parts: &[&[u8]], n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let s = parts.concat();
    let (mut out, mut last) = (Zeroizing::new(Vec::new()), Zeroizing::new(Vec::new()));
    for i in 1..=255u8 {
        last = hmac(k, &[&last, &s, &[i]])?;
        out.extend_from_slice(&last);
        if out.len() >= n {
            break;
        }
    }
    out.truncate(n);
    Ok(out)
}

/// Everything after the exchange of the public values.
struct Keys {
    shared: Zeroizing<Vec<u8>>,
    ids: Vec<u8>,
    /// Ke || Ki.
    keys: Zeroizing<Vec<u8>>,
}

impl Keys {
    fn new(secret: &[u8], ids: &[u8]) -> Result<Keys> {
        let shared = hmac(&[0; 32], &[secret])?;
        let keys = expand(&shared, &[b"EAP-EKE Keys", ids], 48)?;
        Ok(Keys {
            shared,
            ids: ids.to_vec(),
            keys,
        })
    }

    /// A protected field: IV, ciphertext, MAC.
    fn protect(&self, iv: &[u8], m: &[u8]) -> Result<Vec<u8>> {
        let c = [iv, &encrypt(&self.keys, iv, m)?].concat();
        let t = hmac(&self.keys[16..], &[&c])?;
        Ok([&c[..], &t].concat())
    }

    fn open(&self, m: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (c, t) = m.split_at(m.len() - 32);
        check(nextssl_core::ct_eq(&hmac(&self.keys[16..], &[c])?, t))?;
        decrypt(&self.keys, &c[..16], &c[16..])
    }

    /// Auth_S, Auth_P and the MSK.
    fn finish(&self, nonces: &[u8], transcript: &[u8]) -> Result<[Zeroizing<Vec<u8>>; 3]> {
        let ka = expand(&self.shared, &[b"EAP-EKE Ka", &self.ids, nonces], 32)?;
        let msk = expand(
            &self.shared,
            &[b"EAP-EKE Exported Keys", &self.ids, nonces],
            SS,
        )?;
        Ok([
            hmac(&ka, &[b"EAP-EKE server", transcript])?,
            hmac(&ka, &[b"EAP-EKE peer", transcript])?,
            msk,
        ])
    }
}

/// Lengths of the protected fields with one and with two nonces.
const ONE: usize = 16 + 16 + 32;
const TWO: usize = 16 + 32 + 32;

/// The rest of a run, waiting for the next message.
type Next = Box<dyn FnOnce(&[u8]) -> Result<PakeStep> + Send>;
struct Wait(Next);

impl PakeState for Wait {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<PakeStep> {
        (self.0)(msg)
    }
}

fn wait(f: impl FnOnce(&[u8]) -> Result<PakeStep> + Send + 'static) -> Box<dyn PakeState> {
    Box::new(Wait(Box::new(f)))
}

fn send(
    m: Vec<u8>,
    f: impl FnOnce(&[u8]) -> Result<PakeStep> + Send + 'static,
) -> Result<PakeStep> {
    Ok(PakeStep::Send(wait(f), m))
}

fn done(key: &[u8], last: Option<Vec<u8>>) -> Result<PakeStep> {
    Ok(PakeStep::Done(
        SharedSecret::from_bytes(key, Len::fixed(SS))?,
        last,
    ))
}

fn check(ok: bool) -> Result<()> {
    if ok {
        return Ok(());
    }
    Err(Error::AuthenticationFailed)
}

struct Alg {
    id_server: Vec<u8>,
    id_peer: Vec<u8>,
}

impl Pake for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(PW),
            ss: Some(Len::fixed(SS)),
            ..Sizes::NONE
        }
    }

    fn start(
        &self,
        role: PakeRole,
        password: &[u8],
        context: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<(Box<dyn PakeState>, Vec<u8>)> {
        PW.check("password", password.len())?;
        nextssl_core::check_len("context", context.len(), 0, CONTEXT)?;
        let p = Ring::new(P)?;
        let ids = [&self.id_server[..], &self.id_peer].concat();
        let k = expand(&hmac(&[0; 32], &[password])?, &[&ids], 16)?;
        let (g, own, iv, nonce, iv2) = (
            p.num(&[G]),
            draw::<LEN>(rng)?,
            draw::<16>(rng)?,
            draw::<16>(rng)?,
            draw::<16>(rng)?,
        );
        let hidden = [
            &iv[..],
            &encrypt(&k, &iv[..], &p.bytes(&p.pow(&g, &own[..])))?,
        ]
        .concat();
        let start = context.to_vec();
        if matches!(role, PakeRole::Initiator) {
            return Ok((
                wait({
                    let hidden = hidden.clone();
                    move |m| {
                        Len::fixed(16 + LEN + ONE).check("message", m.len())?;
                        let y = public(&p, &decrypt(&k, &m[..16], &m[16..16 + LEN])?)?;
                        let keys = Keys::new(&p.bytes(&p.pow(&y, &own[..])), &ids)?;
                        let theirs = keys.open(&m[16 + LEN..])?;
                        let nonces = Zeroizing::new([&theirs[..], &nonce[..]].concat());
                        let [server, peer, msk] =
                            keys.finish(&nonces, &[&start, &hidden, m].concat())?;
                        send(
                            [keys.protect(&iv2[..], &nonces)?, server.to_vec()].concat(),
                            move |m| {
                                Len::fixed(ONE + 32).check("message", m.len())?;
                                check(nextssl_core::ct_eq(&keys.open(&m[..ONE])?, &nonce[..]))?;
                                check(nextssl_core::ct_eq(&m[ONE..], &peer))?;
                                done(&msk, None)
                            },
                        )
                    }
                }),
                hidden,
            ));
        }
        let iv3 = draw::<16>(rng)?;
        let waiting = wait(move |m| {
            Len::fixed(16 + LEN).check("message", m.len())?;
            let y = public(&p, &decrypt(&k, &m[..16], &m[16..])?)?;
            let keys = Keys::new(&p.bytes(&p.pow(&y, &own[..])), &ids)?;
            let answer = [hidden, keys.protect(&iv2[..], &nonce[..])?].concat();
            let transcript = [&start, m, &answer].concat();
            send(answer, move |m| {
                Len::fixed(TWO + 32).check("message", m.len())?;
                let nonces = keys.open(&m[..TWO])?;
                check(nextssl_core::ct_eq(&nonces[..16], &nonce[..]))?;
                let [server, peer, msk] = keys.finish(&nonces, &transcript)?;
                check(nextssl_core::ct_eq(&m[TWO..], &server))?;
                done(
                    &msk,
                    Some([keys.protect(&iv3[..], &nonces[16..])?, peer.to_vec()].concat()),
                )
            })
        });
        Ok((waiting, Vec::new()))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Pake>> {
    let id_server = params.opt_bytes("id_server")?.unwrap_or(b"server").to_vec();
    nextssl_core::check_len("id_server", id_server.len(), 0, 65535)?;
    let id_peer = params.opt_bytes("id_peer")?.unwrap_or(b"peer").to_vec();
    nextssl_core::check_len("id_peer", id_peer.len(), 0, 65535)?;
    Ok(Box::new(Alg { id_server, id_peer }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Value;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Random bytes from a list.
    struct Feed(Vec<u8>);

    impl EntropySource for Feed {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            assert!(
                self.0.len() >= out.len(),
                "{} random bytes are missing",
                out.len()
            );
            out.copy_from_slice(&self.0.drain(..out.len()).collect::<Vec<_>>());
            Ok(())
        }
    }

    type Outcome = Result<(Vec<Vec<u8>>, SharedSecret, SharedSecret)>;

    /// One run; `spoil` changes one bit of one message.
    fn run(v: &serde_json::Value, passwords: [&[u8]; 2], spoil: Option<(usize, usize)>) -> Outcome {
        let h = |n: &str| unhex(&v[format!("{n}_hex")]);
        let start = |role, pw, side: &str| {
            let mut p = Params::new();
            for (k, x) in v[format!("params_{side}")]
                .as_object()
                .into_iter()
                .flatten()
            {
                p = match x.as_u64() {
                    Some(n) => p.with(k, Value::U32(n as u32)),
                    None => p.with(k, Value::Bytes(unhex(x))),
                };
            }
            let mut rng = Feed(h(&format!("rng_{side}")));
            let r = new(&p)?.start(role, pw, &h("context"), &mut rng)?;
            assert!(rng.0.is_empty(), "random bytes left");
            Ok(r)
        };
        let (a, mut msg) = start(PakeRole::Initiator, passwords[0], "a")?;
        let (b, none) = start(PakeRole::Responder, passwords[1], "b")?;
        assert!(none.is_empty());
        let mut states = [Some(a), Some(b)];
        let mut keys = [None, None];
        let mut messages = Vec::new();
        for turn in 1.. {
            messages.push(msg.clone());
            if let Some((_, bit)) = spoil.filter(|s| s.0 + 1 == turn) {
                let at = bit / 8 % msg.len();
                msg[at] ^= 1 << (bit % 8);
            }
            let me = turn % 2;
            match states[me].take().unwrap().step(&msg)? {
                PakeStep::Send(s, m) => {
                    states[me] = Some(s);
                    msg = m;
                }
                PakeStep::Done(k, last) => {
                    keys[me] = Some(k);
                    match last {
                        Some(m) => msg = m,
                        None => break,
                    }
                }
            }
        }
        let [a, b] = keys;
        Ok((messages, a.unwrap(), b.unwrap()))
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[format!("{n}_hex")]);
            let pw = h("password");
            let (m, a, b) = run(v, [&pw, &pw], None).unwrap();
            let want: Vec<Vec<u8>> = v["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(unhex)
                .collect();
            for (i, (m, w)) in m.iter().zip(&want).enumerate() {
                assert_eq!(m, w, "{} message {i}", v["id"]);
            }
            assert_eq!(m.len(), want.len());
            assert_eq!(a.as_bytes(), h("ss"), "{}", v["id"]);
            assert_eq!(a, b);
            let other = [&pw[..], b"!"].concat();
            for p in [[&other[..], &pw], [&pw, &other]] {
                assert!(run(v, p, None).map_or(true, |(_, a, b)| a != b));
            }
            for (i, m) in m.iter().enumerate() {
                for bit in [7, m.len() * 4 + 1, m.len() * 8 - 8] {
                    let r = run(v, [&pw, &pw], Some((i, bit)));
                    assert!(r.map_or(true, |(_, a, b)| a != b), "message {i} bit {bit}");
                }
            }
        }
    }
}
