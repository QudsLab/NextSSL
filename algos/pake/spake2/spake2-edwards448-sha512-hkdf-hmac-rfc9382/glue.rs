//! SPAKE2 (RFC 9382) over edwards448 with SHA-512, HKDF and HMAC. The scheme steps follow RFC 9382; the big-number or
//! group arithmetic is the crate named in algo.toml. The password is stretched with scrypt (parameter `ln`, N = 2^ln, r
//! = 8, p = 1) over the length-prefixed password and identities, as section 3.2 of RFC 9383 recommends; the RFC leaves
//! this step to the application. Parameters `id_a` and `id_b` are the identities. Both sides send a share, then a key
//! confirmation; the context is the associated data of the key schedule.

use ed448_goldilocks::{CompressedEdwardsY, EdwardsPoint as Point, EdwardsScalar as Num};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac as _};
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use sha2::{Digest, Sha512};

/// The two fixed points of the RFC, compressed.
const M: &[u8] = &[
    0xb6, 0x22, 0x10, 0x38, 0xa7, 0x75, 0xec, 0xd0, 0x07, 0xa4, 0xe4, 0xdd, 0xe3, 0x9f, 0xd7, 0x6a,
    0xe9, 0x1d, 0x3c, 0xf0, 0xcc, 0x92, 0xbe, 0x8f, 0x0c, 0x2f, 0xa6, 0xd6, 0xb6, 0x6f, 0x9a, 0x12,
    0x94, 0x2f, 0x5a, 0x92, 0x64, 0x61, 0x09, 0x15, 0x22, 0x92, 0x46, 0x4f, 0x3e, 0x63, 0xd3, 0x54,
    0x70, 0x1c, 0x78, 0x48, 0xd9, 0xfc, 0x3b, 0x88, 0x80,
];
const N: &[u8] = &[
    0x60, 0x34, 0xc6, 0x5b, 0x66, 0xe4, 0xcd, 0x7a, 0x49, 0xb0, 0xed, 0xec, 0x3e, 0x3c, 0x9c, 0xcc,
    0x45, 0x88, 0xaf, 0xd8, 0xcf, 0x32, 0x4e, 0x29, 0xf0, 0xa8, 0x4a, 0x07, 0x25, 0x31, 0xc4, 0xdb,
    0xf9, 0x7f, 0xf9, 0xaf, 0x19, 0x5e, 0xd7, 0x14, 0xa6, 0x89, 0x25, 0x1f, 0x08, 0xf8, 0xe0, 0x6e,
    0x2d, 0x1f, 0x24, 0xa0, 0xff, 0xc0, 0x14, 0x66, 0x00,
];
/// Length of the hash output.
const HASH: usize = 64;
const PW: Len = Len::range(1, 1024);
const TEXT: usize = 1024;
/// Numbers made from the password.
const COUNT: usize = 1;

/// Bytes of an encoded point (RFC 8032) and of a number.
const POINT: usize = 57;
const NUM: usize = 56;

fn enc(p: &Point) -> Vec<u8> {
    p.to_affine().compress().to_bytes().to_vec()
}

/// A point of the prime-order group, not the identity.
fn dec(b: &[u8]) -> Result<Point> {
    let bad = Error::ProtocolAborted("the message is not a point of the group");
    let Ok(b) = <[u8; POINT]>::try_from(b) else {
        return Err(bad);
    };
    match Option::<Point>::from(CompressedEdwardsY(b).decompress().map(|p| p.to_edwards())) {
        Some(p) if bool::from(p.is_torsion_free()) && p != Point::IDENTITY && enc(&p) == b => Ok(p),
        _ => Err(bad),
    }
}

fn base(s: &Num) -> Point {
    Point::GENERATOR * s
}

/// Multiplication with the cofactor 4.
fn clear(p: Point) -> Point {
    p.double().double()
}

/// The number in big-endian.
fn be(s: &Num) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(s.to_bytes().iter().rev().copied().collect())
}

/// A big-endian byte string modulo the group order.
fn num(b: &[u8]) -> Num {
    let k = Num::from(256u32);
    b.iter()
        .fold(Num::ZERO, |v, b| v * k + Num::from(u32::from(*b)))
}

fn draw(rng: &mut dyn EntropySource) -> Result<Zeroizing<Num>> {
    let mut b = Zeroizing::new([0u8; NUM + 16]);
    rng.fill(&mut b[..])?;
    Ok(Zeroizing::new(num(&b[..])))
}

/// A 64-bit little-endian length and the bytes.
fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u64).to_le_bytes());
    out.extend_from_slice(b);
}

/// HKDF without salt.
fn kdf(ikm: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let h = Hkdf::<Sha512>::new(None, ikm);
    h.expand_multi_info(info, out)
        .map_err(|_| Error::Backend("hkdf"))
}

/// The confirmation MAC.
fn mac(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut m =
        <Hmac<Sha512> as KeyInit>::new_from_slice(key).map_err(|_| Error::Backend("mac key"))?;
    m.update(data);
    Ok(m.finalize().into_bytes().to_vec())
}

/// `COUNT` numbers from the password: scrypt (N = 2^ln, r = 8, p = 1) over the length-prefixed password and
/// identities, each number from 16 bytes more than the group order has.
fn stretch(ln: u8, password: &[u8], a: &[u8], b: &[u8]) -> Result<Zeroizing<[Num; COUNT]>> {
    let mut input = Zeroizing::new(Vec::new());
    [password, a, b].iter().for_each(|p| put(&mut input, p));
    let mut out = Zeroizing::new([0u8; COUNT * (NUM + 16)]);
    let bad = |_| Error::Backend("scrypt parameters");
    let params = scrypt::Params::new(ln, 8, 1).map_err(bad)?;
    scrypt::scrypt(&input, b"", &params, &mut out[..]).map_err(|_| Error::Backend("scrypt"))?;
    Ok(Zeroizing::new(std::array::from_fn(|i| {
        num(&out[i * (NUM + 16)..(i + 1) * (NUM + 16)])
    })))
}

struct Alg {
    ln: u8,
    a: Vec<u8>,
    b: Vec<u8>,
}

/// What a side remembers between its first message and the answer.
struct Waiting {
    first: bool,
    w: Zeroizing<Num>,
    x: Zeroizing<Num>,
    share: Vec<u8>,
    a: Vec<u8>,
    b: Vec<u8>,
    aad: Vec<u8>,
}

struct Confirm {
    want: Vec<u8>,
    key: Zeroizing<Vec<u8>>,
}

/// Makes the share x P + w M (side A) or x P + w N (side B).
fn begin(
    first: bool,
    w: Zeroizing<Num>,
    x: Zeroizing<Num>,
    a: &[u8],
    b: &[u8],
    aad: &[u8],
) -> Result<Waiting> {
    let share = enc(&(base(&x) + dec(if first { M } else { N })? * *w));
    Ok(Waiting {
        first,
        w,
        x,
        share,
        a: a.to_vec(),
        b: b.to_vec(),
        aad: aad.to_vec(),
    })
}

/// The session key and the confirmation messages of A and B.
type Keys = (Zeroizing<Vec<u8>>, [Vec<u8>; 2]);

impl Waiting {
    fn keys(&self, other: &[u8]) -> Result<Keys> {
        let mask = dec(if self.first { N } else { M })? * *self.w;
        let k = Zeroizing::new(enc(&clear((dec(other)? - mask) * *self.x)));
        let (pa, pb) = if self.first {
            (&self.share[..], other)
        } else {
            (other, &self.share[..])
        };
        let mut tt = Zeroizing::new(Vec::new());
        [&self.a, &self.b, pa, pb, &k, &be(&self.w)]
            .iter()
            .for_each(|p| put(&mut tt, p));
        let h = Zeroizing::new(Sha512::digest(&*tt).to_vec());
        let (ke, ka) = h.split_at(HASH / 2);
        let mut kc = Zeroizing::new([0u8; HASH]);
        kdf(ka, &[b"ConfirmationKeys", &self.aad], &mut kc[..])?;
        let tag = |k: &[u8]| mac(k, &tt);
        Ok((
            Zeroizing::new(ke.to_vec()),
            [tag(&kc[..HASH / 2])?, tag(&kc[HASH / 2..])?],
        ))
    }
}

impl PakeState for Waiting {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<PakeStep> {
        Len::fixed(POINT).check("message", msg.len())?;
        let (key, [ca, cb]) = self.keys(msg)?;
        let (mine, want) = if self.first { (ca, cb) } else { (cb, ca) };
        Ok(PakeStep::Send(Box::new(Confirm { want, key }), mine))
    }
}

impl PakeState for Confirm {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<PakeStep> {
        Len::fixed(self.want.len()).check("message", msg.len())?;
        if !nextssl_core::ct_eq(&self.want, msg) {
            return Err(Error::AuthenticationFailed);
        }
        Ok(PakeStep::Done(
            SharedSecret::from_bytes(&self.key, Len::fixed(HASH / 2))?,
            None,
        ))
    }
}

impl Pake for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(PW),
            ss: Some(Len::fixed(HASH / 2)),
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
        nextssl_core::check_len("context", context.len(), 0, TEXT)?;
        let w = Zeroizing::new(stretch(self.ln, password, &self.a, &self.b)?[0]);
        let first = matches!(role, PakeRole::Initiator);
        let state = begin(first, w, draw(rng)?, &self.a, &self.b, context)?;
        let share = state.share.clone();
        Ok((Box::new(state), share))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Pake>> {
    let id = |n| params.opt_bytes(n).map(|b| b.unwrap_or_default().to_vec());
    let (a, b) = (id("id_a")?, id("id_b")?);
    nextssl_core::check_len("id_a", a.len(), 0, TEXT)?;
    nextssl_core::check_len("id_b", b.len(), 0, TEXT)?;
    let ln = params.opt_u32("ln")?.unwrap_or(15);
    if !(10..=20).contains(&ln) {
        return Err(Error::InvalidInput("ln must be 10 to 20"));
    }
    Ok(Box::new(Alg { ln: ln as u8, a, b }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Value;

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
            let h = |n: &str| unhex(&v[n]);
            let s = |n: &str| Zeroizing::new(num(&h(n)));
            let (a, b, aad) = (h("a_hex"), h("b_hex"), h("aad_hex"));
            let one = begin(true, s("w_hex"), s("x_hex"), &a, &b, &aad).unwrap();
            let two = begin(false, s("w_hex"), s("y_hex"), &a, &b, &aad).unwrap();
            assert_eq!(
                (&one.share, &two.share),
                (&h("pa_hex"), &h("pb_hex")),
                "{}",
                v["id"]
            );
            for (key, tags) in [one.keys(&two.share).unwrap(), two.keys(&one.share).unwrap()] {
                assert_eq!(key[..], h("key_hex"), "{}", v["id"]);
                assert_eq!(tags, [h("ca_hex"), h("cb_hex")], "{}", v["id"]);
            }
        }
    }

    /// The password stretching against the separate Python implementation (hashlib.scrypt).
    #[test]
    fn password() {
        let w = stretch(10, b"password", b"client", b"server").unwrap();
        let all: Vec<u8> = w.iter().flat_map(|w| be(w).to_vec()).collect();
        assert_eq!(all, unhex(&"14bab84b49c7a2d16f12f8cb7b6de23c7b46e17b69ae722268f000333002f19a64187575aafcd2ffe087d42dbf92244a221c0d428b77add2".into()));
    }

    #[test]
    fn exchange() {
        let alg = |a: &str| {
            let p = Params::new()
                .with("ln", Value::U32(10))
                .with("id_a", Value::Bytes(a.into()));
            new(&p).unwrap()
        };
        let go = |pa: &[u8],
                  pb: &[u8],
                  ca: &[u8],
                  cb: &[u8],
                  ib: &str|
         -> Result<(SharedSecret, SharedSecret)> {
            let (a, ma) = alg("alice").start(PakeRole::Initiator, pa, ca, &mut Stream(1))?;
            let (b, mb) = alg(ib).start(PakeRole::Responder, pb, cb, &mut Stream(2))?;
            let (PakeStep::Send(a, ma), PakeStep::Send(b, mb)) = (a.step(&mb)?, b.step(&ma)?)
            else {
                panic!()
            };
            let (PakeStep::Done(ka, _), PakeStep::Done(kb, _)) = (a.step(&mb)?, b.step(&ma)?)
            else {
                panic!()
            };
            Ok((ka, kb))
        };
        let (a, b) = go(b"pw", b"pw", b"c", b"c", "alice").unwrap();
        assert_eq!(a, b);
        assert!(go(b"pw", b"pW", b"c", b"c", "alice").is_err());
        assert!(go(b"pw", b"pw", b"c", b"d", "alice").is_err());
        assert!(go(b"pw", b"pw", b"c", b"c", "eve").is_err());
        assert!(dec(&[0; POINT]).is_err() && dec(&[]).is_err());
    }
}
