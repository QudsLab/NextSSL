//! SESPAKE over id-GostR3410-2001-CryptoPro-A with GOST R 34.11-2012 (256 bits). The scheme steps follow the RFC; the
//! big-number or group arithmetic is the crate named in algo.toml. The context is the identifier of both parties; there
//! is one point Q (ind = 1). The caller must count the failed runs and refuse further ones as section 4.2 of the RFC
//! demands.

use hmac::{Hmac, KeyInit, Mac};
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use primeorder::elliptic_curve::bigint::{Odd, U256};
use primeorder::elliptic_curve::ff::PrimeField;
use primeorder::elliptic_curve::hazmat::FieldArithmetic;
use primeorder::elliptic_curve::ops::BatchInvert;
use primeorder::elliptic_curve::point::PointCompression;
use primeorder::elliptic_curve::scalar::{FromUintUnchecked, IsHigh};
use primeorder::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use primeorder::elliptic_curve::subtle::{Choice, ConstantTimeGreater};
use primeorder::elliptic_curve::{self, Curve, CurveArithmetic, PrimeCurve, PrimeCurveArithmetic};
use primeorder::{point_arithmetic, wnaf, PrimeCurveParams};
use streebog::{Digest, Streebog256, Streebog512};

/// Length of the shared secret.
const SS: usize = 32;
const PW: Len = Len::range(1, 1024);
const CONTEXT: usize = 1024;

const ORDER_HEX: &str = "ffffffffffffffffffffffffffffffff6c611070995ad10045841b09b761b893";
const MODULUS_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd97";

/// id-GostR3410-2001-CryptoPro-A-ParamSet (RFC 4357).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct TheCurve;

impl Curve for TheCurve {
    type FieldBytesSize = primeorder::elliptic_curve::consts::U32;
    type Uint = U256;
    const ORDER: Odd<U256> = Odd::<U256>::from_be_hex(ORDER_HEX);
}

impl PrimeCurve for TheCurve {}

impl PointCompression for TheCurve {
    const COMPRESS_POINTS: bool = false;
}

#[allow(deprecated)] // `bits` inside the macro of primefield
mod field {
    use super::U256;
    use primeorder::elliptic_curve::ff::PrimeField;
    use primeorder::elliptic_curve::subtle::{Choice, ConstantTimeEq, CtOption};

    primefield::monty_field_params! {
        name: FieldParams,
        modulus: super::MODULUS_HEX,
        uint: U256,
        byte_order: primefield::ByteOrder::BigEndian,
        multiplicative_generator: 7,
        doc: "Montgomery parameters of the field"
    }
    primefield::monty_field_element! {
        name: FieldElement,
        params: FieldParams,
        uint: U256,
        doc: "Element of the field"
    }
    primefield::monty_field_arithmetic! {
        name: FieldElement,
        params: FieldParams,
        uint: U256
    }
}

#[allow(deprecated)] // `bits` inside the macro of primefield
mod scalar {
    use super::U256;
    use primeorder::elliptic_curve::ff::PrimeField;
    use primeorder::elliptic_curve::subtle::{Choice, ConstantTimeEq, CtOption};

    primefield::monty_field_params! {
        name: ScalarParams,
        modulus: super::ORDER_HEX,
        uint: U256,
        byte_order: primefield::ByteOrder::BigEndian,
        multiplicative_generator: 2,
        doc: "Montgomery parameters of the scalars"
    }
    primefield::monty_field_element! {
        name: Scalar,
        params: ScalarParams,
        uint: U256,
        doc: "Scalar modulo the group order"
    }
    primefield::monty_field_arithmetic! {
        name: Scalar,
        params: ScalarParams,
        uint: U256
    }
    primefield::monty_field_reduce! {
        name: Scalar,
        params: ScalarParams,
        uint: U256,
    }
}

pub use field::FieldElement;
pub use scalar::Scalar;

impl BatchInvert for FieldElement {}
elliptic_curve::scalar_impls!(TheCurve, Scalar);
wnaf::impl_wnaf_size_for_scalar!(Scalar);

impl AsRef<Scalar> for Scalar {
    fn as_ref(&self) -> &Scalar {
        self
    }
}

impl FromUintUnchecked for Scalar {
    type Uint = U256;

    fn from_uint_unchecked(uint: Self::Uint) -> Self {
        Self::from_uint_unchecked(uint)
    }
}

impl IsHigh for Scalar {
    fn is_high(&self) -> Choice {
        const HALF: U256 = TheCurve::ORDER.as_ref().shr_vartime(1);
        self.to_canonical().ct_gt(&HALF)
    }
}

type AffinePoint = primeorder::AffinePoint<TheCurve>;
type ProjectivePoint = primeorder::ProjectivePoint<TheCurve>;
type Sec1Point = elliptic_curve::sec1::Sec1Point<TheCurve>;

impl CurveArithmetic for TheCurve {
    type AffinePoint = AffinePoint;
    type ProjectivePoint = ProjectivePoint;
    type Scalar = Scalar;
}

impl FieldArithmetic for TheCurve {
    type FieldElement = FieldElement;
}

impl PrimeCurveArithmetic for TheCurve {
    type CurveGroup = ProjectivePoint;
}

impl PrimeCurveParams for TheCurve {
    type PointArithmetic = point_arithmetic::EquationAIsMinusThree;
    type Backend = primeorder::mul_backend::VariableOnly;
    const EQUATION_A: FieldElement = FieldElement::from_hex_vartime(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd94",
    );
    const EQUATION_B: FieldElement = FieldElement::from_hex_vartime(
        "00000000000000000000000000000000000000000000000000000000000000a6",
    );
    const GENERATOR: (FieldElement, FieldElement) = (
        FieldElement::from_hex_vartime(
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        FieldElement::from_hex_vartime(
            "8d91e471e0989cda27df505a453f2b7635294f2ddf23e3b122acc99c9e9f1e14",
        ),
    );
}

/// A big-endian byte string modulo the group order.
fn num(b: &[u8]) -> Scalar {
    let k = Scalar::from(256u32);
    b.iter()
        .fold(Scalar::ZERO, |v, b| v * k + Scalar::from(u32::from(*b)))
}

/// Random bytes of a private number: 16 more than the group order has.
const WIDE: usize = 48;

/// A private number, not 0.
fn number(rng: &mut dyn EntropySource) -> Result<Zeroizing<Scalar>> {
    let mut b = Zeroizing::new([0u8; WIDE]);
    rng.fill(&mut b[..])?;
    match num(&b[..]) {
        s if s == Scalar::ZERO => Err(Error::EntropyFailure("no usable number")),
        s => Ok(Zeroizing::new(s)),
    }
}

fn enc(p: &ProjectivePoint) -> Vec<u8> {
    p.to_affine().to_sec1_point(false).as_bytes().to_vec()
}

/// An uncompressed point of the curve, not the identity.
fn dec(b: &[u8]) -> Result<ProjectivePoint> {
    let p = Sec1Point::from_bytes(b)
        .ok()
        .filter(|p| b.len() == 65 && !p.is_identity());
    let p = p.and_then(|p| Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&p)));
    p.map(ProjectivePoint::from)
        .ok_or(Error::ProtocolAborted("invalid point"))
}

/// The point Q_1 of appendix A.1.1 (coordinates big-endian), with unknown discrete logarithm.
const Q_IND: &[u8] = &[
    0x04, 0xa6, 0x9d, 0x51, 0xca, 0xf1, 0xa3, 0x09, 0xfa, 0x9e, 0x9b, 0x66, 0x18, 0x77, 0x59, 0xb0,
    0x17, 0x4c, 0x27, 0x4e, 0x08, 0x03, 0x56, 0xf2, 0x3c, 0xfc, 0xbf, 0xe8, 0x4d, 0x39, 0x6a, 0xd7,
    0xbb, 0x5d, 0x26, 0xf2, 0x9e, 0xcc, 0x2e, 0x9a, 0xc0, 0x40, 0x4d, 0xcf, 0x79, 0x86, 0xfa, 0x55,
    0xfe, 0x94, 0x98, 0x63, 0x62, 0x17, 0x0f, 0x54, 0xb9, 0x61, 0x64, 0x26, 0xa6, 0x59, 0x78, 0x6d,
    0xac,
];
/// The number of the point Q.
const IND: u8 = 1;
const SALT: usize = 16;
const POINT: usize = 64;

/// Both coordinates little-endian.
fn encode(p: &ProjectivePoint) -> Vec<u8> {
    let b = enc(p);
    b[1..33]
        .iter()
        .rev()
        .chain(b[33..].iter().rev())
        .copied()
        .collect()
}

fn decode(b: &[u8]) -> Result<ProjectivePoint> {
    Len::fixed(POINT).check("message", b.len())?;
    let (x, y) = b.split_at(32);
    dec(&[4]
        .into_iter()
        .chain(x.iter().rev().copied())
        .chain(y.iter().rev().copied())
        .collect::<Vec<u8>>())
}

/// Q_PW, the point of the password.
fn password_point(pw: &[u8], salt: &[u8]) -> Result<ProjectivePoint> {
    let mut f = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2::<Hmac<Streebog512>>(pw, salt, 2000, &mut f[..])
        .map_err(|_| Error::Backend("pbkdf2"))?;
    f.reverse();
    Ok(dec(Q_IND)? * num(&f[..]))
}

/// The key from the difference point `q` and the own number, and whether `q` was a point of the subgroup.
fn key(q: ProjectivePoint, own: &Scalar) -> (Zeroizing<Vec<u8>>, bool) {
    let bad = q == ProjectivePoint::IDENTITY;
    let q = if bad {
        ProjectivePoint::GENERATOR * own
    } else {
        q
    };
    (
        Zeroizing::new(Streebog256::digest(encode(&(q * own))).to_vec()),
        !bad,
    )
}

/// MAC_A for `side` 1 and MAC_B for `side` 2.
fn mac(k: &[u8], side: u8, id: &[u8], salt: &[u8], u: [&[u8]; 2]) -> Result<Vec<u8>> {
    let mut m =
        <Hmac<Streebog256> as KeyInit>::new_from_slice(k).map_err(|_| Error::Backend("hmac"))?;
    for p in [&[side], id, &[IND], salt, u[0], u[1]] {
        m.update(p);
    }
    Ok(m.finalize().into_bytes().to_vec())
}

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

struct Alg;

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
        let (pw, id) = (Zeroizing::new(password.to_vec()), context.to_vec());
        let own = number(rng)?;
        if matches!(role, PakeRole::Initiator) {
            let hello = [&[IND], context].concat();
            return Ok((
                wait(move |m| {
                    Len::fixed(1 + SALT).check("message", m.len())?;
                    if m[0] != IND {
                        return Err(Error::ProtocolAborted("unknown point Q"));
                    }
                    let salt = m[1..].to_vec();
                    let q = password_point(&pw, &salt)?;
                    let u1 = encode(&(ProjectivePoint::GENERATOR * *own - q));
                    send(u1.clone(), move |u2| {
                        let (k, fine) = key(decode(u2)? - q, &own);
                        let theirs = mac(&k, 2, &id, &salt, [&u1, u2])?;
                        send(mac(&k, 1, &id, &salt, [&u1, u2])?, move |m| {
                            check(nextssl_core::ct_eq(m, &theirs) && fine)?;
                            done(&k, None)
                        })
                    })
                }),
                hello,
            ));
        }
        let mut salt = [0; SALT];
        rng.fill(&mut salt)?;
        let first = wait(move |m| {
            check(m == [&[IND], &id[..]].concat())?;
            send([&[IND], &salt[..]].concat(), move |u1| {
                let q = password_point(&pw, &salt)?;
                let (k, fine) = key(decode(u1)? + q, &own);
                let u2 = encode(&(ProjectivePoint::GENERATOR * *own + q));
                let theirs = mac(&k, 1, &id, &salt, [u1, &u2])?;
                let mine = mac(&k, 2, &id, &salt, [u1, &u2])?;
                send(u2, move |m| {
                    check(nextssl_core::ct_eq(m, &theirs) && fine)?;
                    done(&k, Some(mine))
                })
            })
        });
        Ok((first, Vec::new()))
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn Pake>> {
    Ok(Box::new(Alg))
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
