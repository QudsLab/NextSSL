//! VKO GOST R 34.10-2001 over id-GostR3410-2001-CryptoPro-A with GOST R 34.11-94. The scheme steps follow the RFC; the
//! big-number or group arithmetic is the crate named in algo.toml. Keys and the UKM are little-endian as in the
//! certificates; the UKM is the parameter `ukm` (default 1).

use gost94::{Digest, Gost94CryptoPro};
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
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

/// Length of a scalar.
const SCALAR: usize = 32;
/// Length of a public key: both coordinates, little-endian.
const POINT: usize = 64;
const SS: usize = 32;

/// A little-endian number modulo the order.
fn num(b: &[u8]) -> Scalar {
    let k = Scalar::from(256u32);
    b.iter()
        .rev()
        .fold(Scalar::ZERO, |v, b| v * k + Scalar::from(u32::from(*b)))
}

fn enc(p: &ProjectivePoint) -> Zeroizing<Vec<u8>> {
    let p = p.to_affine().to_sec1_point(false);
    let b = &p.as_bytes()[1..];
    Zeroizing::new(
        b[..32]
            .iter()
            .rev()
            .chain(b[32..].iter().rev())
            .copied()
            .collect(),
    )
}

fn dec(b: &[u8]) -> Result<ProjectivePoint> {
    Len::fixed(POINT).check("pk", b.len())?;
    let (x, y) = b.split_at(32);
    let b: Vec<u8> = [4]
        .into_iter()
        .chain(x.iter().rev().copied())
        .chain(y.iter().rev().copied())
        .collect();
    let p = Sec1Point::from_bytes(&b)
        .ok()
        .and_then(|p| Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&p)));
    p.map(ProjectivePoint::from).ok_or(Error::InvalidInput(
        "the public key is not a point of the curve",
    ))
}

struct Vko {
    ukm: Vec<u8>,
}

impl Kex for Vko {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(POINT)),
            sk: Some(Len::fixed(SCALAR)),
            ss: Some(Len::fixed(SS)),
            seed: Some(Len::fixed(SCALAR + 16)),
            ..Sizes::NONE
        }
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SCALAR + 16).check("seed", seed.len())?;
        let d = Zeroizing::new(num(seed.as_bytes()));
        if *d == Scalar::ZERO {
            return Err(Error::InvalidInput("the seed gives the private key 0"));
        }
        let pk =
            PublicKey::from_bytes(&enc(&(ProjectivePoint::GENERATOR * *d)), Len::fixed(POINT))?;
        let sk = Zeroizing::new(d.to_repr().iter().rev().copied().collect::<Vec<u8>>());
        Ok((pk, PrivateKey::from_bytes(&sk, Len::fixed(SCALAR))?))
    }

    fn agree(&self, sk: &PrivateKey, peer: &PublicKey) -> Result<SharedSecret> {
        Len::fixed(SCALAR).check("sk", sk.as_bytes().len())?;
        let (d, q) = (Zeroizing::new(num(sk.as_bytes())), dec(peer.as_bytes())?);
        // the cofactor of the curve is 1
        let k = q * *Zeroizing::new(*d * num(&self.ukm));
        if k == ProjectivePoint::IDENTITY {
            return Err(Error::InvalidInput("the private key is 0"));
        }
        SharedSecret::from_bytes(
            &Zeroizing::new(Gost94CryptoPro::digest(&enc(&k)[..]).to_vec()),
            Len::fixed(SS),
        )
    }
}

/// Registry constructor. `ukm`: user keying material, a little-endian number that is not 0.
pub fn new(params: &Params) -> Result<Box<dyn Kex>> {
    let ukm = params.opt_bytes("ukm")?.unwrap_or(&[1]).to_vec();
    nextssl_core::check_len("ukm", ukm.len(), 1, 8)?;
    if ukm.iter().all(|b| *b == 0) {
        return Err(Error::InvalidInput("the ukm must not be 0"));
    }
    Ok(Box::new(Vko { ukm }))
}
