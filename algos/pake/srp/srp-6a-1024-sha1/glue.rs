//! Adapter: `srp` 0.6.0 (SRP-6a, RFC 5054 1024-bit group, SHA-1: the RFC 5054 test-vector suite) -> nextssl `Pake`.
//! Initiator = client, responder = server; `context` is the user name. The responder derives its salt and verifier from the
//! password at `start` (a real server would store them; the trait has no registration step). Messages:
//! 1 client A; 2 server `salt_len(1) || salt || B`; 3 client M1; 4 server M2. Both sides get the crate's premaster-derived key
//! (variable length, at most 128 bytes: the raw premaster secret S of RFC 5054). Proofs are checked in constant time by the crate; a failure ends the exchange.

use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use sha1::Sha1;
use srp::client::{SrpClient, SrpClientVerifier};
use srp::groups::G_1024;
use srp::server::{SrpServer, SrpServerVerifier};

const PW_MAX: usize = 256;
const CTX_MAX: usize = 128;
const SALT: usize = 16;
const KEY_MAX: usize = 128;
const PUB_MAX: usize = 128;

fn draw(rng: &mut dyn EntropySource, n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut v = Zeroizing::new(vec![0u8; n]);
    rng.fill(&mut v)?;
    Ok(v)
}

fn abort<T, E>(m: &'static str) -> impl FnOnce(E) -> Result<T> {
    move |_| Err(Error::ProtocolAborted(m))
}

struct ClientWaitB {
    a: Zeroizing<Vec<u8>>,
    user: Vec<u8>,
    pw: Zeroizing<Vec<u8>>,
}
struct ClientWaitM2 {
    ver: SrpClientVerifier<Sha1>,
}
struct ServerWaitA {
    b: Zeroizing<Vec<u8>>,
    v: Zeroizing<Vec<u8>>,
    salt: Vec<u8>,
}
struct ServerWaitM1 {
    ver: SrpServerVerifier<Sha1>,
}

impl PakeState for ClientWaitB {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<PakeStep> {
        nextssl_core::check_len("message", msg.len(), 1 + SALT + 1, 1 + SALT + PUB_MAX)?;
        let salt_len = msg[0] as usize;
        if salt_len != SALT || msg.len() < 1 + salt_len + 1 {
            return Err(Error::ProtocolAborted("srp: bad salt length"));
        }
        let (salt, b_pub) = msg[1..].split_at(salt_len);
        let client = SrpClient::<Sha1>::new(&G_1024);
        let ver = client
            .process_reply(&self.a, &self.user, &self.pw, salt, b_pub)
            .or_else(abort("srp: server value rejected"))?;
        let m1 = ver.proof().to_vec();
        Ok(PakeStep::Send(Box::new(ClientWaitM2 { ver }), m1))
    }
}

impl PakeState for ClientWaitM2 {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<PakeStep> {
        self.ver
            .verify_server(msg)
            .or_else(abort("srp: server proof rejected"))?;
        let ss = SharedSecret::from_bytes(self.ver.key(), Len::range(1, KEY_MAX))?;
        Ok(PakeStep::Done(ss, None))
    }
}

impl PakeState for ServerWaitA {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<PakeStep> {
        nextssl_core::check_len("message", msg.len(), 1, PUB_MAX)?;
        let server = SrpServer::<Sha1>::new(&G_1024);
        let ver = server
            .process_reply(&self.b, &self.v, msg)
            .or_else(abort("srp: client value rejected"))?;
        let b_pub = server.compute_public_ephemeral(&self.b, &self.v);
        let mut reply = vec![self.salt.len() as u8];
        reply.extend_from_slice(&self.salt);
        reply.extend_from_slice(&b_pub);
        Ok(PakeStep::Send(Box::new(ServerWaitM1 { ver }), reply))
    }
}

impl PakeState for ServerWaitM1 {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<PakeStep> {
        self.ver
            .verify_client(msg)
            .or_else(abort("srp: client proof rejected"))?;
        let ss = SharedSecret::from_bytes(self.ver.key(), Len::range(1, KEY_MAX))?;
        Ok(PakeStep::Done(ss, Some(self.ver.proof().to_vec())))
    }
}

struct Alg;

impl Pake for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, PW_MAX)),
            ss: Some(Len::range(1, KEY_MAX)),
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
        nextssl_core::check_len("password", password.len(), 1, PW_MAX)?;
        nextssl_core::check_len("context", context.len(), 1, CTX_MAX)?;
        let a_or_b = draw(rng, 32)?;
        match role {
            PakeRole::Initiator => {
                let a_pub = SrpClient::<Sha1>::new(&G_1024).compute_public_ephemeral(&a_or_b);
                let st = ClientWaitB {
                    a: a_or_b,
                    user: context.to_vec(),
                    pw: Zeroizing::new(password.to_vec()),
                };
                Ok((Box::new(st), a_pub))
            }
            PakeRole::Responder => {
                let salt = draw(rng, SALT)?;
                let v = Zeroizing::new(
                    SrpClient::<Sha1>::new(&G_1024).compute_verifier(context, password, &salt),
                );
                let st = ServerWaitA {
                    b: a_or_b,
                    v,
                    salt: salt.to_vec(),
                };
                Ok((Box::new(st), Vec::new()))
            }
        }
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pake>> {
    Ok(Box::new(Alg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;
    use serde_json::Value as J;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn send(s: PakeStep) -> (Box<dyn PakeState>, Vec<u8>) {
        match s {
            PakeStep::Send(st, m) => (st, m),
            PakeStep::Done(..) => panic!("finished early"),
        }
    }

    /// RFC 5054 Appendix B: the client draws a, the server draws b then the salt; A, B and the premaster
    /// secret S (the crate's key) must match the RFC on both sides.
    #[test]
    fn full_exchange_rfc5054() {
        let j: J = serde_json::from_str(include_str!("kat/vectors.json")).unwrap();
        let v = &j["vectors"][0];
        let h = |f: &str| unhex(v[f].as_str().unwrap());
        let (user, pw) = (
            v["user"].as_str().unwrap().as_bytes(),
            v["password"].as_str().unwrap().as_bytes(),
        );
        let alg = new(&Params::new()).unwrap();
        let mut ra = FixedEntropy::new(&h("a_hex"));
        let mut rb = FixedEntropy::new(&[h("b_hex"), h("salt_hex")].concat());
        let (client, m1) = alg.start(PakeRole::Initiator, pw, user, &mut ra).unwrap();
        assert_eq!(m1, h("A_hex"), "A");
        let (server, m0) = alg.start(PakeRole::Responder, pw, user, &mut rb).unwrap();
        assert!(m0.is_empty());
        let (server, m2) = send(server.step(&m1).unwrap());
        assert_eq!(
            m2,
            [vec![16u8], h("salt_hex"), h("B_hex")].concat(),
            "salt and B"
        );
        let (client, m3) = send(client.step(&m2).unwrap());
        let (ss_server, m4) = match server.step(&m3).unwrap() {
            PakeStep::Done(ss, Some(m4)) => (ss, m4),
            _ => panic!("server did not finish with M2"),
        };
        let ss_client = match client.step(&m4).unwrap() {
            PakeStep::Done(ss, None) => ss,
            _ => panic!("client did not finish"),
        };
        assert_eq!(ss_server.as_bytes(), &h("premaster_hex")[..], "S server");
        assert_eq!(ss_client.as_bytes(), &h("premaster_hex")[..], "S client");
    }

    #[test]
    fn wrong_password_aborts() {
        let alg = new(&Params::new()).unwrap();
        let mut ra = FixedEntropy::new(&[3u8; 32]);
        let mut rb = FixedEntropy::new(&[5u8; 48]);
        let (client, m1) = alg
            .start(PakeRole::Initiator, b"pw-1", b"user", &mut ra)
            .unwrap();
        let (server, _) = alg
            .start(PakeRole::Responder, b"pw-2", b"user", &mut rb)
            .unwrap();
        let (server, m2) = send(server.step(&m1).unwrap());
        let (_, m3) = send(client.step(&m2).unwrap());
        assert!(matches!(server.step(&m3), Err(Error::ProtocolAborted(_))));
    }
}
