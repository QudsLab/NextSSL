//! CPace (X448, SHAKE256). The scheme steps follow draft-irtf-cfrg-cpace-21; the big-number or group arithmetic is the
//! crate named in algo.toml. The context is the channel identifier CI (put the party names into it), parameter `sid` is
//! the session id and `ad` the own associated data, which is sent after the share. Initiator-responder transcript. One
//! message from each side; a wrong password gives different keys, not an error: confirm the key in the protocol above.

use crypto_bigint::modular::ConstMontyForm;
use crypto_bigint::U448;
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;

/// Input block size of the hash function.
const BLOCK: usize = 136;

/// `n` bytes of the hash.
fn hash(parts: &[&[u8]], n: usize) -> Zeroizing<Vec<u8>> {
    let mut h = Shake256::default();
    parts.iter().for_each(|p| h.update(p));
    let mut out = Zeroizing::new(vec![0; n]);
    h.finalize_xof().read(&mut out);
    out
}

/// The domain separation of the group.
const DSI: &[u8] = b"CPace448";
const POINT: usize = 56;
const NUM: usize = 56;
type Generator = [u8; POINT];

crypto_bigint::const_monty_params!(P, U448, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
type F = ConstMontyForm<P, { U448::LIMBS }>;

/// The u coordinate of map_to_curve_elligator2 (RFC 9380, section 6.7.1) for v^2 = u^3 + J u^2 + u, without
/// branches on the input.
fn map(r: &[u8]) -> [u8; POINT] {
    let f = |x: u32| F::new(&U448::from_u32(x));
    let (one, j, half) = (F::ONE, f(156326), U448::from_be_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffff80000000000000000000000000000000000000000000000000000000"));
    let r = F::new(&U448::from_le_slice(r));
    let d = one + r.square().neg();
    // 1 / d, and 1 when d is 0
    let i = d.pow(&U448::from_be_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffffffffffffffffffffffffffffffffffffffffffffffffffffd")) + (one - d.pow(&U448::from_be_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffffffffffffffffffffffffffffffffffffffffffffffffffffe")));
    let x1 = j.neg() * i;
    let g = x1 * (x1.square() + j * x1 + one);
    let chi = g.pow(&U448::from_be_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffff7fffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    // 1 when g is not a square, else 0
    let other = (chi.square() - chi) * F::new(&half);
    let x = x1 + other * (x1.neg() - j - x1);
    let mut out = [0; POINT];
    out.copy_from_slice(x.retrieve().to_le_bytes().as_ref());
    out
}

fn generator(s: &[&[u8]]) -> Result<Generator> {
    Ok(map(&hash(s, 56)))
}

/// X448; a low-order point is an error.
fn multiply(k: &[u8; NUM], p: &[u8; POINT]) -> Result<Vec<u8>> {
    let r = x448::x448(*k, *p).ok_or(Error::ProtocolAborted("low-order point"))?;
    if nextssl_core::ct_eq(&r, &[0; POINT]) {
        return Err(Error::ProtocolAborted("low-order point"));
    }
    Ok(r.to_vec())
}

fn share(k: &[u8; NUM], g: &Generator) -> Result<Vec<u8>> {
    multiply(k, g)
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
        rng.fill(&mut k[..])?;
        let share = share(&k, &g)?;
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
        assert_eq!(g[..], h("g"));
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
