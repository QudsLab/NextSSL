//! Elliptic-curve Diffie-Hellman over BW6-767: y^2 = x^3 + a x + b, 767-bit field, 381-bit prime group order. Arithmetic:
//! arkworks `ark-ec` / `ark-ff`; the curve parameters come from arkworks-rs/curves bw6_767.
//!
//! sk = scalar 1..n-1, big-endian, 48 bytes. pk = 0x04 || x || y, big-endian, 96 bytes each. The secret is the x coordinate
//! of h * sk * peer (h = the cofactor) and is not hashed. Peer points off the curve or of low order are refused. seed = 64
//! bytes, reduced modulo n (FIPS 186-5 A.2.1 style).
//!
//! The arithmetic of ark-ec runs in variable time: do not use long-lived secrets where an attacker can measure it.
// The arkworks derive macros test their own `asm` feature inside this crate.
#![allow(unexpected_cfgs)]

use ark_ec::{
    short_weierstrass::{Affine, SWCurveConfig},
    AffineRepr, CurveConfig, CurveGroup,
};
use ark_ff::{BigInteger, Fp, MontBackend, MontConfig, MontFp, PrimeField, Zero};
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};

/// Coordinate field; the generator is a quadratic non-residue.
#[derive(MontConfig)]
#[modulus = "496597749679620867773432037469214230242402307330180853437434581099336634619713640485778675608223760166307530047354464605410050411581079376994803852937842168733702867087556948851016246640584660942486895230518034810309227309966899431"]
#[generator = "3"]
pub struct FqConfig;
type Fq = Fp<MontBackend<FqConfig, 12>, 12>;

/// Scalar field: the prime order of the base point.
#[derive(MontConfig)]
#[modulus = "4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787"]
#[generator = "2"]
pub struct FrConfig;
type Fr = Fp<MontBackend<FrConfig, 6>, 6>;

struct Curve;

impl CurveConfig for Curve {
    type BaseField = Fq;
    type ScalarField = Fr;
    const COFACTOR: &'static [u64] = &[
        0x9fed0006fffaaabc,
        0xfae29bffb34d7c0d,
        0xc51e35fba8145036,
        0x58c9927410ca3a62,
        0x7772b64205a0bc67,
        0x26212b5cf67cecaf,
        3,
    ];
    const COFACTOR_INV: Fr = MontFp!(
        "1707860402533867312515920333330662452399178546610458136488910471176197226039103222144872611321997303708365553992812"
    );
}

impl SWCurveConfig for Curve {
    const COEFF_A: Fq = MontFp!("0");
    const COEFF_B: Fq = MontFp!("1");
    const GENERATOR: Affine<Self> = Affine::new_unchecked(
        MontFp!(
        "127687253511432941835499154999732953539969793860764514205013635996439242747457934431893570832266740963864950713809357287070846939000367049554519743864924323440810949629217677483481194663331926309250818003412838087592587472550707218"
    ),
        MontFp!(
        "415570529523170147223250223671601071129165798689804006717876771297003017718159840368703823786319144396618898691682149260290217115399107531975419658973137909698922937988511368601419289861827304905241655385035120916874417442125721204"
    ),
    );
}

const FIELD: usize = 96;
const SCALAR: usize = 48;
const SEED: usize = 64;
const PK: usize = 1 + 2 * FIELD;
const SS: usize = FIELD;
const BAD: Error = Error::InvalidInput("the public key is not a valid point of the curve");

/// Big-endian bytes to a field element; values at or above the modulus are refused.
fn element<F: PrimeField>(b: &[u8]) -> Option<F> {
    let v = F::from_be_bytes_mod_order(b);
    let back = Zeroizing::new(v.into_bigint().to_bytes_be());
    let (zero, low) = back.split_at(back.len() - b.len());
    (zero.iter().all(|z| *z == 0) && low == b).then_some(v)
}

fn put<F: PrimeField>(v: F, out: &mut [u8]) {
    let b = Zeroizing::new(v.into_bigint().to_bytes_be());
    out.copy_from_slice(&b[b.len() - out.len()..]);
}

fn scalar(sk: &[u8]) -> Result<Zeroizing<Fr>> {
    nextssl_core::check_len("sk", sk.len(), SCALAR, SCALAR)?;
    match element::<Fr>(sk) {
        Some(v) if !v.is_zero() => Ok(Zeroizing::new(v)),
        _ => Err(Error::InvalidInput("the secret key must be in 1..n-1")),
    }
}

fn point(pk: &[u8]) -> Result<Affine<Curve>> {
    nextssl_core::check_len("pk", pk.len(), PK, PK)?;
    if pk[0] != 4 {
        return Err(BAD);
    }
    let x = element::<Fq>(&pk[1..1 + FIELD]).ok_or(BAD)?;
    let y = element::<Fq>(&pk[1 + FIELD..]).ok_or(BAD)?;
    let p = Affine::new_unchecked(x, y);
    if p.is_on_curve() {
        Ok(p)
    } else {
        Err(BAD)
    }
}

/// x || y, 96 bytes each.
fn encode(p: &Affine<Curve>, out: &mut [u8]) -> Result<()> {
    let (x, y) = p.xy().ok_or(BAD)?;
    let (a, b) = out.split_at_mut(FIELD);
    put(x, a);
    put(y, b);
    Ok(())
}

struct Impl;

impl Kex for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SCALAR)),
            ss: Some(Len::fixed(SS)),
            seed: Some(Len::fixed(SEED)),
            ..Sizes::NONE
        }
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        nextssl_core::check_len("seed", seed.len(), SEED, SEED)?;
        let k = Zeroizing::new(Fr::from_be_bytes_mod_order(seed.as_bytes()));
        if k.is_zero() {
            return Err(Error::InvalidInput(
                "the seed is zero modulo the group order",
            ));
        }
        let mut sk = Zeroizing::new([0u8; SCALAR]);
        put(*k, &mut sk[..]);
        let mut pk = [4u8; PK];
        encode(
            &(Affine::<Curve>::generator() * *k).into_affine(),
            &mut pk[1..],
        )?;
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk[..], Len::fixed(SCALAR))?,
        ))
    }

    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        let k = scalar(sk.as_bytes())?;
        let p = point(peer_pk.as_bytes())?.mul_by_cofactor();
        if p.is_zero() {
            return Err(Error::InvalidInput("the public key has low order"));
        }
        let q = Zeroizing::new((p * *k).into_affine());
        let mut b = Zeroizing::new([0u8; 2 * FIELD]);
        encode(&q, &mut b[..])?;
        SharedSecret::from_bytes(&b[..SS], Len::fixed(SS))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kex>> {
    Ok(Box::new(Impl))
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
        let any = Len::range(0, usize::MAX);
        let mut n = 0;
        for v in j["vectors"].as_array().unwrap() {
            let seed = Seed::from_bytes(&unhex(&v["seed_hex"]), any).unwrap();
            let (pk, sk) = Impl.keypair_from_seed(&seed).unwrap();
            assert_eq!(pk.as_bytes(), unhex(&v["pk_hex"]));
            assert_eq!(sk.as_bytes(), unhex(&v["sk_hex"]));
            let mut peer = unhex(&v["peer_pk_hex"]);
            let good = PublicKey::from_bytes(&peer, any).unwrap();
            assert_eq!(
                Impl.agree(&sk, &good).unwrap().as_bytes(),
                unhex(&v["ss_hex"])
            );
            peer[PK - 1] ^= 1;
            assert!(Impl
                .agree(&sk, &PublicKey::from_bytes(&peer, any).unwrap())
                .is_err());
            peer[PK - 1] ^= 1;
            peer[1..1 + FIELD].fill(0xff);
            assert!(Impl
                .agree(&sk, &PublicKey::from_bytes(&peer, any).unwrap())
                .is_err());
            for bad in [vec![0u8; SCALAR], vec![0xff; SCALAR]] {
                let bad = PrivateKey::from_bytes(&bad, any).unwrap();
                assert!(Impl.agree(&bad, &good).is_err());
            }
            n += 1;
        }
        assert_eq!(n, 4);
        assert!((Affine::<Curve>::generator() * Fr::from(0u64))
            .into_affine()
            .is_zero());
    }
}
