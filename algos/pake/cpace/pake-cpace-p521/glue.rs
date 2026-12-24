//! CPace (P-521, SHA-512). The scheme steps follow draft-irtf-cfrg-cpace-21; the big-number or group arithmetic is the
//! crate named in algo.toml. The context is the channel identifier CI (put the party names into it), parameter `sid` is
//! the session id and `ad` the own associated data, which is sent after the share. Initiator-responder transcript. One
//! message from each side; a wrong password gives different keys, not an error: confirm the key in the protocol above.

use hash2curve::GroupDigest;
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use p521::elliptic_curve::point::AffineCoordinates;
use p521::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p521::elliptic_curve::PrimeField;
use p521::{AffinePoint, NistP521, ProjectivePoint, Scalar, Sec1Point};
use sha2::{Digest, Sha512};

/// Input block size of the hash function.
const BLOCK: usize = 128;

/// The first `n` bytes of the hash.
fn hash(parts: &[&[u8]], n: usize) -> Zeroizing<Vec<u8>> {
    let mut h = Sha512::new();
    parts.iter().for_each(|p| h.update(p));
    Zeroizing::new(h.finalize()[..n].to_vec())
}

/// The domain separation of the group.
const DSI: &[u8] = b"CPaceP521_XMD:SHA-512_SSWU_NU_";
const POINT: usize = 133;
const NUM: usize = 66;
type Generator = ProjectivePoint;

fn generator(s: &[&[u8]]) -> Result<Generator> {
    <NistP521 as GroupDigest>::encode_from_bytes(s, &[DSI, b"_DST"])
        .map_err(|_| Error::Backend("encode_to_curve"))
}

/// The number: 1 to the group order minus 1, anything else is refused.
fn number(k: &[u8; NUM]) -> Result<Scalar> {
    match Option::<Scalar>::from(Scalar::from_repr((*k).into())) {
        Some(s) if s != Scalar::ZERO => Ok(s),
        _ => Err(Error::EntropyFailure("no usable number")),
    }
}

fn share(k: &[u8; NUM], g: &Generator) -> Result<Vec<u8>> {
    Ok((g * &number(k)?)
        .to_affine()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec())
}

/// The x coordinate of the product; a wrong point is an error.
fn multiply(k: &[u8; NUM], p: &[u8; POINT]) -> Result<Vec<u8>> {
    let p = Sec1Point::from_bytes(p).ok().filter(|p| !p.is_identity());
    let p = p.and_then(|p| Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&p)));
    let p = p.ok_or(Error::ProtocolAborted("the share is not a valid point"))?;
    Ok((ProjectivePoint::from(p) * number(k)?)
        .to_affine()
        .x()
        .to_vec())
}

/// Length of the session key.
const ISK: usize = 64;
const PW: Len = Len::range(1, 1 << 16);
const TEXT: usize = 1 << 16;

/// The bytes with their length in LEB128 in front.
fn lv(out: &mut Vec<u8>, b: &[u8]) {
    let mut n = b.len();
    while n > 127 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(b);
}

fn lv_cat(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::new());
    parts.iter().for_each(|p| lv(&mut v, p));
    v
}

/// The secret generator of this password and session.
fn calculate_generator(prs: &[u8], ci: &[u8], sid: &[u8]) -> Result<Generator> {
    // the padding fills the first block of the hash
    let pad = vec![0; (BLOCK - 1).saturating_sub(lv_cat(&[DSI, prs]).len())];
    generator(&[&lv_cat(&[DSI, prs, &pad, ci, sid])])
}

/// The session key from the common secret and both messages, initiator first.
fn session_key(sid: &[u8], k: &[u8], a: (&[u8], &[u8]), b: (&[u8], &[u8])) -> Zeroizing<Vec<u8>> {
    let front = lv_cat(&[&[DSI, b"_ISK"].concat(), sid, k]);
    hash(&[&front, &lv_cat(&[a.0, a.1, b.0, b.1])], ISK)
}

struct Alg {
    sid: Vec<u8>,
    ad: Vec<u8>,
}

struct Waiting {
    first: bool,
    sid: Vec<u8>,
    ad: Vec<u8>,
    k: Zeroizing<[u8; NUM]>,
    share: Vec<u8>,
}

impl PakeState for Waiting {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<PakeStep> {
        Len::range(POINT, POINT + TEXT).check("message", msg.len())?;
        let (other, ad) = msg.split_at(POINT);
        let secret = Zeroizing::new(multiply(&self.k, &std::array::from_fn(|i| other[i]))?);
        let (mine, theirs) = ((&self.share[..], &self.ad[..]), (other, ad));
        let (a, b) = if self.first {
            (mine, theirs)
        } else {
            (theirs, mine)
        };
        let key = session_key(&self.sid, &secret, a, b);
        Ok(PakeStep::Done(
            SharedSecret::from_bytes(&key, Len::fixed(ISK))?,
            None,
        ))
    }
}

impl Pake for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(PW),
            ss: Some(Len::fixed(ISK)),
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
        let g = calculate_generator(password, context, &self.sid)?;
        let mut k = Zeroizing::new([0u8; NUM]);
        let mut share_ = Err(Error::EntropyFailure("no usable number"));
        for _ in 0..100 {
            rng.fill(&mut k[..])?;
            // 521 bits
            k[0] &= 1;
            share_ = share(&k, &g);
            if share_.is_ok() {
                break;
            }
        }
        let share = share_?;
        let msg = [&share[..], &self.ad].concat();
        let first = matches!(role, PakeRole::Initiator);
        Ok((
            Box::new(Waiting {
                first,
                sid: self.sid.clone(),
                ad: self.ad.clone(),
                k,
                share,
            }),
            msg,
        ))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Pake>> {
    let get = |n| params.opt_bytes(n).map(|b| b.unwrap_or_default().to_vec());
    let (sid, ad) = (get("sid")?, get("ad")?);
    nextssl_core::check_len("sid", sid.len(), 0, TEXT)?;
    nextssl_core::check_len("ad", ad.len(), 0, TEXT)?;
    Ok(Box::new(Alg { sid, ad }))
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

    /// The vectors of the draft.
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = &j["vectors"][0];
        let h = |n: &str| unhex(&v[format!("{n}_hex")]);
        let g = calculate_generator(&h("prs"), &h("ci"), &h("sid")).unwrap();
        assert_eq!(g.to_affine().to_sec1_point(false).as_bytes(), h("g"));
        let k = |n: &str| -> [u8; NUM] { h(n).try_into().unwrap() };
        assert_eq!(share(&k("a"), &g).unwrap(), h("ya"));
        assert_eq!(share(&k("b"), &g).unwrap(), h("yb"));
        for (k, y) in [(k("a"), h("yb")), (k("b"), h("ya"))] {
            let s = multiply(&k, &y.try_into().unwrap()).unwrap();
            assert_eq!(s, h("k"));
            let key = session_key(
                &h("sid"),
                &s,
                (&h("ya"), &h("ad_a")),
                (&h("yb"), &h("ad_b")),
            );
            assert_eq!(key[..], h("isk"));
        }
    }

    #[test]
    fn exchange() {
        let go = |pa: &[u8], pb: &[u8], sa: &str, sb: &str, spoil: usize| {
            let alg = |s: &str| {
                new(&Params::new()
                    .with("sid", Value::Bytes(s.into()))
                    .with("ad", Value::Bytes(b"ad".to_vec())))
                .unwrap()
            };
            let (a, ma) = alg(sa)
                .start(PakeRole::Initiator, pa, b"c", &mut Stream(1))
                .unwrap();
            let (b, mut mb) = alg(sb)
                .start(PakeRole::Responder, pb, b"c", &mut Stream(2))
                .unwrap();
            if spoil > 0 {
                let at = mb.len() - spoil;
                mb[at] ^= 1;
            }
            match (a.step(&mb), b.step(&ma)) {
                (Ok(PakeStep::Done(a, None)), Ok(PakeStep::Done(b, None))) => a == b,
                _ => false,
            }
        };
        assert!(go(b"pw", b"pw", "s", "s", 0));
        assert!(!go(b"pw", b"pW", "s", "s", 0));
        assert!(!go(b"pw", b"pw", "s", "t", 0));
        assert!(!go(b"pw", b"pw", "s", "s", 1));
        assert!(!go(b"pw", b"pw", "s", "s", 9));
        assert!(multiply(&[1; NUM], &[0; POINT]).is_err());
    }
}
