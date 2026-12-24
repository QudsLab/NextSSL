//! VKO GOST R 34.10-2012 with 256-bit output over the 512-bit curve of parameter set A. The scheme steps follow the
//! RFC; the big-number or group arithmetic is the crate named in algo.toml. Keys and the UKM are little-endian as in
//! the certificates; the UKM is the parameter `ukm` (default 1).

use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};
use primeorder::elliptic_curve::bigint::{Odd, U512};
use primeorder::elliptic_curve::ff::PrimeField;
use primeorder::elliptic_curve::hazmat::FieldArithmetic;
use primeorder::elliptic_curve::ops::BatchInvert;
use primeorder::elliptic_curve::point::PointCompression;
use primeorder::elliptic_curve::scalar::{FromUintUnchecked, IsHigh};
use primeorder::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use primeorder::elliptic_curve::subtle::{Choice, ConstantTimeGreater};
use primeorder::elliptic_curve::{self, Curve, CurveArithmetic, PrimeCurve, PrimeCurveArithmetic};
use primeorder::{point_arithmetic, wnaf, PrimeCurveParams};
use streebog::{Digest, Streebog256};

const ORDER_HEX: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff27e69532f48d89116ff22b8d4e0560609b4b38abfad2b85dcacdb1411f10b275";
const MODULUS_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc7";

/// id-tc26-gost-3410-12-512-paramSetA (RFC 7836).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct TheCurve;

impl Curve for TheCurve {
    type FieldBytesSize = primeorder::elliptic_curve::consts::U64;
    type Uint = U512;
    const ORDER: Odd<U512> = Odd::<U512>::from_be_hex(ORDER_HEX);
}

impl PrimeCurve for TheCurve {}

impl PointCompression for TheCurve {
    const COMPRESS_POINTS: bool = false;
}

#[allow(deprecated)] // `bits` inside the macro of primefield
mod field {
    use super::U512;
    use primeorder::elliptic_curve::ff::PrimeField;
    use primeorder::elliptic_curve::subtle::{Choice, ConstantTimeEq, CtOption};

    primefield::monty_field_params! {
        name: FieldParams,
        modulus: super::MODULUS_HEX,
        uint: U512,
        byte_order: primefield::ByteOrder::BigEndian,
        multiplicative_generator: 5,
        doc: "Montgomery parameters of the field"
    }
    primefield::monty_field_element! {
        name: FieldElement,
        params: FieldParams,
        uint: U512,
        doc: "Element of the field"
    }
    primefield::monty_field_arithmetic! {
        name: FieldElement,
        params: FieldParams,
        uint: U512
    }
}

#[allow(deprecated)] // `bits` inside the macro of primefield
mod scalar {
    use super::U512;
    use primeorder::elliptic_curve::ff::PrimeField;
    use primeorder::elliptic_curve::subtle::{Choice, ConstantTimeEq, CtOption};

    primefield::monty_field_params! {
        name: ScalarParams,
        modulus: super::ORDER_HEX,
        uint: U512,
        byte_order: primefield::ByteOrder::BigEndian,
        multiplicative_generator: 2,
        doc: "Montgomery parameters of the scalars"
    }
    primefield::monty_field_element! {
        name: Scalar,
        params: ScalarParams,
        uint: U512,
        doc: "Scalar modulo the group order"
    }
    primefield::monty_field_arithmetic! {
        name: Scalar,
        params: ScalarParams,
        uint: U512
    }
    primefield::monty_field_reduce! {
        name: Scalar,
        params: ScalarParams,
        uint: U512,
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
    type Uint = U512;

    fn from_uint_unchecked(uint: Self::Uint) -> Self {
        Self::from_uint_unchecked(uint)
    }
}

impl IsHigh for Scalar {
    fn is_high(&self) -> Choice {
        const HALF: U512 = TheCurve::ORDER.as_ref().shr_vartime(1);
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
    const EQUATION_A: FieldElement = FieldElement::from_hex_vartime("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc4");
    const EQUATION_B: FieldElement = FieldElement::from_hex_vartime("e8c2505dedfc86ddc1bd0b2b6667f1da34b82574761cb0e879bd081cfd0b6265ee3cb090f30d27614cb4574010da90dd862ef9d4ebee4761503190785a71c760");
    const GENERATOR: (FieldElement, FieldElement) = (FieldElement::from_hex_vartime("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003"), FieldElement::from_hex_vartime("7503cfe87a836ae3a61b8816e25450e6ce5e1c93acf1abc1778064fdcbefa921df1626be4fd036e93d75e6a50e3a41e98028fe5fc235f5b889a589cb5215f2a4"));
}

/// Length of a scalar.
const SCALAR: usize = 64;
/// Length of a public key: both coordinates, little-endian.
const POINT: usize = 128;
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
        b[..64]
            .iter()
            .rev()
            .chain(b[64..].iter().rev())
            .copied()
            .collect(),
    )
}

fn dec(b: &[u8]) -> Result<ProjectivePoint> {
    Len::fixed(POINT).check("pk", b.len())?;
    let (x, y) = b.split_at(64);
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
            &Zeroizing::new(Streebog256::digest(&enc(&k)[..]).to_vec()),
            Len::fixed(SS),
        )
    }
}

/// Registry constructor. `ukm`: user keying material, a little-endian number that is not 0.
pub fn new(params: &Params) -> Result<Box<dyn Kex>> {
    let ukm = params.opt_bytes("ukm")?.unwrap_or(&[1]).to_vec();
    nextssl_core::check_len("ukm", ukm.len(), 1, 32)?;
    if ukm.iter().all(|b| *b == 0) {
        return Err(Error::InvalidInput("the ukm must not be 0"));
    }
    Ok(Box::new(Vko { ukm }))
}
