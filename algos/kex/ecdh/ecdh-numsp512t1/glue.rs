//! Elliptic-curve Diffie-Hellman over numsp512t1: a x^2 + y^2 = 1 + d x^2 y^2, 512-bit field, 510-bit prime group order.
//! Arithmetic: arkworks `ark-ec` / `ark-ff`; the curve parameters come from std-curves numsp512t1.
//!
//! sk = scalar 1..n-1, big-endian, 64 bytes. pk = 0x04 || x || y, big-endian, 64 bytes each. The secret is x || y of h * sk *
//! peer (h = the cofactor) and is not hashed. Peer points off the curve or of low order are refused. seed = 80 bytes,
//! reduced modulo n (FIPS 186-5 A.2.1 style).
//!
//! The arithmetic of ark-ec runs in variable time: do not use long-lived secrets where an attacker can measure it.
// The arkworks derive macros test their own `asm` feature inside this crate.
#![allow(unexpected_cfgs)]

use ark_ec::{
    short_weierstrass::{Affine, SWCurveConfig},
    AffineRepr, CurveConfig, CurveGroup,
};
use ark_ff::{BigInteger, Field, Fp, MontBackend, MontConfig, MontFp, PrimeField, Zero};
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};

/// Coordinate field; the generator is a quadratic non-residue.
#[derive(MontConfig)]
#[modulus = "13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006083527"]
#[generator = "5"]
pub struct FqConfig;
type Fq = Fp<MontBackend<FqConfig, 8>, 8>;

/// Scalar field: the prime order of the base point.
#[derive(MontConfig)]
#[modulus = "3351951982485649274893506249551461531869841455148098344430890360930441007518346893020404367996870882777121262593078152830179243535023501253454245088133513"]
#[generator = "3"]
pub struct FrConfig;
type Fr = Fp<MontBackend<FrConfig, 8>, 8>;

struct Curve;

impl CurveConfig for Curve {
    type BaseField = Fq;
    type ScalarField = Fr;
    const COFACTOR: &'static [u64] = &[4];
    const COFACTOR_INV: Fr = MontFp!(
        "2513963986864236956170129687163596148902381091361073758323167770697830755638760169765303275997653162082840946944808614622634432651267625940090683816100135"
    );
}

impl SWCurveConfig for Curve {
    const COEFF_A: Fq = MontFp!(
        "6424574633097494443545886978306967936083862789033855160159206525116678597743574593050898101204974559101473598714357899367423735514057731432666115012601791"
    );
    const COEFF_B: Fq = MontFp!(
        "5229665824526221322403294472679826556667298936967171954042639127933141757100445985164619951947044508254098074315793749001985021420863419064454757658346985"
    );
    const GENERATOR: Affine<Self> = Affine::new_unchecked(
        MontFp!(
        "295526067822983776147917982649184475777557562738835758768521797639397577352998035777625394992844806621208300670627768818843769792821861964829336888978627"
    ),
        MontFp!(
        "4688001498505687022543474910290035403103035704979809223229634101641638413953362685731204845558018742161246793242282979271430066495611204990625158878858492"
    ),
    );
}

/// The curve has a non-square `a`, so its Edwards addition law has exceptions: points are computed on the birationally
/// equivalent Weierstrass curve. SHIFT = A / 3 and SCALE = B for the Montgomery coefficients A = 2 (a + d) / (a - d), B = 4 / (a - d).
const SHIFT: Fq = MontFp!(
        "3485679450594070660159893718163113648805446824042785019680954551844561701447712630760084451110282618887561443140580259374637120667022605826774850598611503"
    );
const SCALE: Fq = MontFp!(
        "2950769578160385119094343843716505181063025348464038318680697788188078925730409084521620944836055571027347528764745272729842520810878752466109097210249016"
    );
const SCALE_INV: Fq = MontFp!(
        "10055855947456947824680518748654384595609524365444295033292671082791323022555160232601405723625177570767523893639864538140315412108959927459825236754403243"
    );
const FIELD: usize = 64;
const SCALAR: usize = 64;
const SEED: usize = 80;
const PK: usize = 1 + 2 * FIELD;
const SS: usize = 2 * FIELD;
const BAD: Error = Error::InvalidInput("the public key is not a valid point of the curve");

/// Curve coordinates to coordinates of the computed model; None for points of low order that have no image.
fn to_model(x: Fq, y: Fq) -> Option<(Fq, Fq)> {
    if x.is_zero() || y == Fq::ONE {
        return None;
    }
    let u = (Fq::ONE + y) * (Fq::ONE - y).inverse()?;
    let v = u * x.inverse()?;
    Some(((u + SHIFT) * SCALE_INV, v * SCALE_INV))
}

/// Inverse of `to_model`.
fn from_model(x: Fq, y: Fq) -> Option<(Fq, Fq)> {
    let u = SCALE * x - SHIFT;
    let v = SCALE * y;
    Some((u * v.inverse()?, (u - Fq::ONE) * (u + Fq::ONE).inverse()?))
}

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
    let (x, y) = to_model(x, y).ok_or(BAD)?;
    let p = Affine::new_unchecked(x, y);
    if p.is_on_curve() {
        Ok(p)
    } else {
        Err(BAD)
    }
}

/// x || y, 64 bytes each.
fn encode(p: &Affine<Curve>, out: &mut [u8]) -> Result<()> {
    let (x, y) = p.xy().and_then(|(x, y)| from_model(x, y)).ok_or(BAD)?;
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
