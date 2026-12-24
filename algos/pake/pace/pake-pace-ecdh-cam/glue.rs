//! PACE ECDH-CAM over brainpoolP256r1 with AES-128. The scheme steps follow the ICAO document; the big-number or group
//! arithmetic is the crate named in algo.toml. The initiator is the terminal, the responder the chip. The password is
//! the input of the key derivation: the CAN, or SHA-1 of the MRZ information. The shared secret is KSenc || KSmac; the
//! context is sent and compared in the first message, which is empty in the ICAO protocol. The parameter `chip_key` is
//! the public key of the chip for the initiator (authenticated by the caller) and the private key for the responder.

use aes::cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit,
};
use aes::Aes128;
use cbc::cipher::block_padding::Iso7816;
use cmac::{Cmac, KeyInit, Mac};
use nextssl_core::{
    EntropySource, Error, Len, Pake, PakeRole, PakeState, PakeStep, Params, Result, SharedSecret,
    Sizes, Zeroizing,
};
use primeorder::elliptic_curve::bigint::{Odd, U256};
use primeorder::elliptic_curve::ff::PrimeField;
use primeorder::elliptic_curve::hazmat::FieldArithmetic;
use primeorder::elliptic_curve::ops::BatchInvert;
use primeorder::elliptic_curve::point::{AffineCoordinates, PointCompression};
use primeorder::elliptic_curve::scalar::{FromUintUnchecked, IsHigh};
use primeorder::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use primeorder::elliptic_curve::subtle::{Choice, ConstantTimeGreater};
use primeorder::elliptic_curve::{self, Curve, CurveArithmetic, PrimeCurve, PrimeCurveArithmetic};
use primeorder::{point_arithmetic, wnaf, PrimeCurveParams};
use sha1::{Digest, Sha1};

/// Length of the shared secret.
const SS: usize = 32;
const PW: Len = Len::range(1, 1024);
const CONTEXT: usize = 1024;

/// The object identifier of this variant.
const OID: [u8; 10] = [4, 0, 127, 0, 7, 2, 2, 4, 6, 2];

fn kdf(k: &[u8], c: u8) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        Sha1::new()
            .chain_update(k)
            .chain_update([0, 0, 0, c])
            .finalize()[..16]
            .to_vec(),
    )
}

/// One block of AES-128, in the direction `encrypt`.
fn block(k: &[u8], b: &[u8], encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    let aes = Aes128::new_from_slice(k).map_err(|_| Error::Backend("aes"))?;
    let mut b = std::array::from_fn::<u8, 16, _>(|i| b[i]).into();
    if encrypt {
        aes.encrypt_block(&mut b);
    } else {
        aes.decrypt_block(&mut b);
    }
    Ok(Zeroizing::new(b.to_vec()))
}

/// A DER length.
fn length(n: usize) -> Vec<u8> {
    match n {
        0..=127 => vec![n as u8],
        128..=255 => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    }
}

/// The authentication token over the public key data object of the received key.
fn token(k: &[u8], public: &[u8]) -> Result<Vec<u8>> {
    let inner = [&[6, 10], &OID[..], &[TAG], &length(public.len()), public].concat();
    let mut m = <Cmac<Aes128> as KeyInit>::new_from_slice(k).map_err(|_| Error::Backend("cmac"))?;
    m.update(&[&[0x7f, 0x49], &length(inner.len())[..], &inner].concat());
    Ok(m.finalize().into_bytes()[..8].to_vec())
}

/// Encryption and MAC key of the session.
fn session(group: &Group, shared: &Element) -> Result<Zeroizing<Vec<u8>>> {
    let k = group.secret(shared)?;
    Ok(Zeroizing::new([&kdf(&k, 1)[..], &kdf(&k, 2)].concat()))
}

type Aes = cbc::Decryptor<Aes128>;

/// The number of the chip, encrypted with the session key.
fn seal(keys: &[u8], n: &[u8]) -> Result<Vec<u8>> {
    let iv = block(&keys[..16], &[0xff; 16], true)?;
    let e = cbc::Encryptor::<Aes128>::new_from_slices(&keys[..16], &iv)
        .map_err(|_| Error::Backend("aes"))?;
    Ok(e.encrypt_padded_vec::<Iso7816>(n))
}

fn open(keys: &[u8], c: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let iv = block(&keys[..16], &[0xff; 16], true)?;
    let d = Aes::new_from_slices(&keys[..16], &iv).map_err(|_| Error::Backend("aes"))?;
    let p = d
        .decrypt_padded_vec::<Iso7816>(c)
        .map_err(|_| Error::AuthenticationFailed)?;
    Len::fixed(32).check("chip authentication data", p.len())?;
    Ok(Zeroizing::new(p))
}

fn scalar(b: &[u8]) -> Result<Scalar> {
    let r = std::array::from_fn::<u8, 32, _>(|i| b[i]);
    Option::<Scalar>::from(Scalar::from_repr(r.into()))
        .filter(|s| *s != Scalar::ZERO)
        .ok_or(Error::InvalidInput("invalid number"))
}

const ORDER_HEX: &str = "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7";
const MODULUS_HEX: &str = "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377";

/// brainpoolP256r1 (RFC 5639).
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
        multiplicative_generator: 11,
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
        multiplicative_generator: 3,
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
    type PointArithmetic = point_arithmetic::EquationAIsGeneric;
    type Backend = primeorder::mul_backend::VariableOnly;
    const EQUATION_A: FieldElement = FieldElement::from_hex_vartime(
        "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
    );
    const EQUATION_B: FieldElement = FieldElement::from_hex_vartime(
        "26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
    );
    const GENERATOR: (FieldElement, FieldElement) = (
        FieldElement::from_hex_vartime(
            "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
        ),
        FieldElement::from_hex_vartime(
            "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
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

/// The x coordinate; the identity is an error.
fn partial(p: &ProjectivePoint) -> Result<Zeroizing<Vec<u8>>> {
    if *p == ProjectivePoint::IDENTITY {
        return Err(Error::ProtocolAborted("the shared point is the identity"));
    }
    Ok(Zeroizing::new(p.to_affine().x().to_vec()))
}

type Element = ProjectivePoint;
/// Tag of a public point.
const TAG: u8 = 0x86;

/// The group: brainpoolP256r1.
#[derive(Clone)]
struct Group;

impl Group {
    fn new() -> Result<Group> {
        Ok(Group)
    }

    fn base(&self) -> Result<Element> {
        Ok(ProjectivePoint::GENERATOR)
    }

    fn mul(&self, p: &Element, k: &Scalar) -> Element {
        p * k
    }

    fn enc(&self, p: &Element) -> Vec<u8> {
        enc(p)
    }

    fn dec(&self, b: &[u8]) -> Result<Element> {
        dec(b)
    }

    fn secret(&self, p: &Element) -> Result<Zeroizing<Vec<u8>>> {
        partial(p)
    }

    fn number(&self, rng: &mut dyn EntropySource) -> Result<Zeroizing<Scalar>> {
        number(rng)
    }

    /// The generic mapping: s * G + H.
    fn generic(&self, s: &[u8], h: &Element) -> Result<Element> {
        Ok(ProjectivePoint::GENERATOR * num(s) + h)
    }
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

struct Alg {
    chip_key: Vec<u8>,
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
        let group = Group::new()?;
        let k = kdf(password, 3);
        let name = context.to_vec();
        let a = group.number(rng)?;
        let own = group.number(rng)?;
        if matches!(role, PakeRole::Initiator) {
            let chip = dec(&self.chip_key)
                .map_err(|_| Error::InvalidInput("the parameter chip_key is not a public key"))?;
            let hello = [&OID[..], context].concat();
            return Ok((
                wait(move |z| {
                    Len::fixed(16).check("message", z.len())?;
                    let s = block(&k, z, false)?;
                    let mapping = group.enc(&group.mul(&group.base()?, &a));
                    send(mapping, move |m| {
                        let theirs = group.dec(m)?;
                        let h = group.mul(&theirs, &a);
                        group.secret(&h)?;
                        let g = group.generic(&s, &h)?;
                        let public = group.enc(&group.mul(&g, &own));
                        send(public.clone(), move |m| {
                            check(m != public)?;
                            let keys = session(&group, &group.mul(&group.dec(m)?, &own))?;
                            let expected = token(&keys[16..], &public)?;
                            send(token(&keys[16..], m)?, move |m| {
                                nextssl_core::check_len("message", m.len(), 24, 56)?;
                                let (m, sealed) = m.split_at(8);
                                check(nextssl_core::ct_eq(m, &expected))?;
                                // the chip proves that it knows its private key
                                check(chip * scalar(&open(&keys, sealed)?)? == theirs)?;
                                done(&keys, None)
                            })
                        })
                    })
                }),
                hello,
            ));
        }
        nextssl_core::check_len("chip_key of the chip", self.chip_key.len(), 32, 32)?;
        let inverse = Option::<Scalar>::from(scalar(&self.chip_key)?.invert())
            .ok_or(Error::InvalidInput("invalid number"))?;
        let proof = Zeroizing::new((inverse * *a).to_repr().to_vec());
        let mut s = Zeroizing::new([0u8; 16]);
        rng.fill(&mut s[..])?;
        let first = wait(move |m| {
            check(m == [&OID[..], &name].concat())?;
            send(block(&k, &s[..], true)?.to_vec(), move |m| {
                let h = group.mul(&group.dec(m)?, &a);
                group.secret(&h)?;
                let g = group.generic(&s[..], &h)?;
                send(group.enc(&group.mul(&group.base()?, &a)), move |m| {
                    let public = group.enc(&group.mul(&g, &own));
                    check(m != public)?;
                    let keys = session(&group, &group.mul(&group.dec(m)?, &own))?;
                    let expected = token(&keys[16..], &public)?;
                    let mine = [token(&keys[16..], m)?, seal(&keys, &proof)?].concat();
                    send(public, move |m| {
                        check(nextssl_core::ct_eq(m, &expected))?;
                        done(&keys, Some(mine))
                    })
                })
            })
        });
        Ok((first, Vec::new()))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn Pake>> {
    let chip_key = params
        .opt_bytes("chip_key")?
        .ok_or(Error::InvalidInput("the parameter chip_key is missing"))?
        .to_vec();
    nextssl_core::check_len("chip_key", chip_key.len(), 32, 65)?;
    Ok(Box::new(Alg { chip_key }))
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
