//! POPRF (RFC 9497, mode 2) with decaf448-SHAKE256. The scheme steps follow the RFC; the big-number or group arithmetic
//! is the crate named in algo.toml. The public input is `info`; the proof is that of one element.

use ed448_goldilocks::elliptic_curve::consts::U28;
use ed448_goldilocks::elliptic_curve::ff::PrimeField;
use ed448_goldilocks::shake::digest::{ExtendableOutput, Update, XofReader};
use ed448_goldilocks::shake::Shake256;
use ed448_goldilocks::{CompressedDecaf, DecafPoint, DecafScalar};
use hash2curve::{ExpandMsg, ExpandMsgXof, Expander};
use nextssl_core::{
    EntropySource, Error, Len, Oprf, Params, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};
use std::num::NonZero;

type Element = DecafPoint;
type Scalar = DecafScalar;
/// Length of an element and of a scalar.
const ELEMENT: usize = 56;
const SCALAR: usize = 56;
/// Random bytes behind a random scalar.
const WIDE: usize = 64;

fn generator() -> Element {
    Element::GENERATOR
}

fn hash_to_group(msg: &[u8], dst: &[u8]) -> Result<Element> {
    Ok(Element::from_uniform_bytes(&*expand(msg, dst)?))
}

fn hash_to_scalar(msg: &[u8], dst: &[u8]) -> Result<Scalar> {
    Ok(reduce(&*expand(msg, dst)?))
}

/// Little-endian bytes modulo the order.
fn reduce(b: &[u8; WIDE]) -> Scalar {
    let f = Scalar::from(256u32);
    b.iter()
        .rev()
        .fold(Scalar::ZERO, |s, b| s * f + Scalar::from(*b))
}

fn encode(e: &Element) -> Vec<u8> {
    e.compress().0.to_vec()
}

fn decode(b: &[u8]) -> Result<Element> {
    Len::fixed(ELEMENT).check("element", b.len())?;
    let p = Option::<Element>::from(CompressedDecaf(std::array::from_fn(|i| b[i])).decompress());
    p.filter(|p| *p != Element::IDENTITY)
        .ok_or(Error::InvalidInput("not an element of the group"))
}

fn scalar_bytes(s: &Scalar) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(s.to_repr().to_vec())
}

fn scalar(b: &[u8]) -> Result<Scalar> {
    Len::fixed(SCALAR).check("scalar", b.len())?;
    Scalar::try_from(b).map_err(|_| Error::InvalidInput("not a scalar"))
}

fn invert(s: &Scalar) -> Result<Scalar> {
    Option::<Scalar>::from(s.invert()).ok_or(Error::InvalidInput("the scalar is 0"))
}

fn expand<const N: usize>(msg: &[u8], dst: &[u8]) -> Result<Zeroizing<[u8; N]>> {
    let (mut out, dst) = (Zeroizing::new([0u8; N]), [dst]);
    let bad = |_| Error::Backend("expand_message");
    let n = NonZero::new(N as u16).ok_or(Error::Backend("expand_message"))?;
    let mut e =
        <ExpandMsgXof<Shake256> as ExpandMsg<U28>>::expand_message(&[msg], &dst, n).map_err(bad)?;
    e.fill_bytes(&mut out[..])
        .map_err(|_| Error::Backend("expand_message"))?;
    Ok(out)
}

/// Prefix of the context string: mode POPRF.
const CONTEXT: &[u8] = b"OPRFV1-\x02-decaf448-SHAKE256";

fn hash(parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut h = Shake256::default();
    parts.iter().for_each(|p| h.update(p));
    let mut out = Zeroizing::new(vec![0; 64]);
    h.finalize_xof().read(&mut out);
    out
}

fn dst(label: &[u8]) -> Vec<u8> {
    [label, CONTEXT].concat()
}

/// The value with its length in front.
fn framed(b: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([&(b.len() as u16).to_be_bytes(), b].concat())
}

fn random(rng: &mut dyn EntropySource) -> Result<Zeroizing<Scalar>> {
    let mut b = Zeroizing::new([0u8; WIDE]);
    rng.fill(&mut b[..])?;
    let s = Zeroizing::new(reduce(&b));
    if *s == Scalar::ZERO {
        return Err(Error::EntropyFailure("no usable scalar"));
    }
    Ok(s)
}

fn input_element(input: &[u8]) -> Result<Element> {
    Len::range(1, 65535).check("input", input.len())?;
    let p = hash_to_group(input, &dst(b"HashToGroup-"))?;
    if encode(&p) == encode(&(generator() * Scalar::ZERO)) {
        return Err(Error::InvalidInput("the input maps to the identity"));
    }
    Ok(p)
}

/// The combined elements M = sum d_i C_i and Z = sum d_i D_i.
fn composites(b: &Element, c: &[Element], d: &[Element]) -> Result<(Element, Element)> {
    let seed = hash(&[&framed(&encode(b)), &framed(&dst(b"Seed-"))]);
    let (mut m, mut z) = (generator() * Scalar::ZERO, generator() * Scalar::ZERO);
    for (i, (c, d)) in c.iter().zip(d).enumerate() {
        let text = [
            &framed(&seed)[..],
            &(i as u16).to_be_bytes(),
            &framed(&encode(c)),
            &framed(&encode(d)),
            b"Composite",
        ];
        let k = hash_to_scalar(&text.concat(), &dst(b"HashToScalar-"))?;
        m += *c * k;
        z += *d * k;
    }
    Ok((m, z))
}

fn challenge(e: [&Element; 5]) -> Result<Scalar> {
    let mut text = e.map(|e| framed(&encode(e)).to_vec()).concat();
    text.extend_from_slice(b"Challenge");
    hash_to_scalar(&text, &dst(b"HashToScalar-"))
}

/// Proof that log_G(B) = log_C(D) = k for all pairs, with the random number `r`.
fn prove(k: &Scalar, b: &Element, c: &[Element], d: &[Element], r: &Scalar) -> Result<Vec<u8>> {
    let (m, z) = composites(b, c, d)?;
    let h = challenge([b, &m, &z, &(generator() * r), &(m * r)])?;
    Ok([&scalar_bytes(&h)[..], &scalar_bytes(&(*r - h * k))].concat())
}

fn verify(b: &Element, c: &[Element], d: &[Element], proof: &[u8]) -> Result<()> {
    Len::fixed(2 * SCALAR).check("proof", proof.len())?;
    let (h, s) = (scalar(&proof[..SCALAR])?, scalar(&proof[SCALAR..])?);
    let (m, z) = composites(b, c, d)?;
    if challenge([b, &m, &z, &(generator() * s + *b * h), &(m * s + z * h)])? != h {
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

/// The number of the public input.
fn tweak(info: &[u8]) -> Result<Scalar> {
    Len::range(0, 65535).check("info", info.len())?;
    hash_to_scalar(
        &[&b"Info"[..], &framed(info)].concat(),
        &dst(b"HashToScalar-"),
    )
}

struct Impl;

impl Oprf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(ELEMENT)),
            sk: Some(Len::fixed(SCALAR)),
            ..Sizes::NONE
        }
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let sk = random(rng)?;
        let pk = PublicKey::from_bytes(&encode(&(generator() * *sk)), Len::fixed(ELEMENT))?;
        Ok((
            pk,
            PrivateKey::from_bytes(&scalar_bytes(&sk), Len::fixed(SCALAR))?,
        ))
    }

    fn blind(
        &self,
        input: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
        let p = input_element(input)?;
        let blind = random(rng)?;
        Ok((scalar_bytes(&blind), encode(&(p * *blind))))
    }

    fn evaluate(
        &self,
        sk: &PrivateKey,
        blinded: &[u8],
        info: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let k = Zeroizing::new(scalar(sk.as_bytes())?);
        let blinded = decode(blinded)?;
        let t = Zeroizing::new(*k + tweak(info)?);
        let evaluated = blinded * *Zeroizing::new(invert(&t)?);
        let proof = prove(
            &t,
            &(generator() * *t),
            &[evaluated],
            &[blinded],
            &*random(rng)?,
        )?;
        Ok((encode(&evaluated), proof))
    }

    fn finalize(
        &self,
        state: &[u8],
        input: &[u8],
        evaluated: &[u8],
        proof: &[u8],
        pk: &PublicKey,
        info: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        Len::range(1, 65535).check("input", input.len())?;
        let blind = Zeroizing::new(scalar(state)?);
        let inverse = Zeroizing::new(invert(&blind)?);
        let evaluated = decode(evaluated)?;
        let tweaked = generator() * tweak(info)? + decode(pk.as_bytes())?;
        decode(&encode(&tweaked))?;
        verify(
            &tweaked,
            &[evaluated],
            &[input_element(input)? * *blind],
            proof,
        )?;
        let n = Zeroizing::new(encode(&(evaluated * *inverse)));
        Ok(hash(&[
            &framed(input),
            &framed(info),
            &framed(&n),
            b"Finalize",
        ]))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Oprf>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// Gives out the fixed scalar of a vector.
    struct Fixed(Vec<u8>);

    impl EntropySource for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            out.fill(0);
            let n = self.0.len();
            out[..n].copy_from_slice(&self.0);
            Ok(())
        }
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let h = |n: &str| unhex(&v[format!("{n}_hex")]);
            let l = |n: &str| {
                v[n].as_array()
                    .unwrap()
                    .iter()
                    .map(unhex)
                    .collect::<Vec<_>>()
            };
            let (pk, sk) = Impl.keygen(&mut Fixed(h("sk"))).unwrap();
            assert_eq!(sk.as_bytes(), h("sk"));
            assert_eq!(pk.as_bytes(), h("pk"));
            let (info, inputs, blinded, evaluated) =
                (h("info"), l("inputs"), l("blinded"), l("evaluated"));
            for (i, input) in inputs.iter().enumerate() {
                let (state, b) = Impl
                    .blind(input, &mut Fixed(l("blinds")[i].clone()))
                    .unwrap();
                assert_eq!(b, blinded[i]);
                let (e, proof) = Impl.evaluate(&sk, &b, &info, &mut Fixed(h("r"))).unwrap();
                assert_eq!(e, evaluated[i]);
                if inputs.len() == 1 {
                    assert_eq!(proof, h("proof"));
                }
                let out = Impl
                    .finalize(&state, input, &e, &proof, &pk, &info)
                    .unwrap();
                assert_eq!(out[..], l("outputs")[i]);
                for bit in 0..2 * SCALAR {
                    let mut p = proof.clone();
                    p[bit] ^= 1;
                    assert!(Impl.finalize(&state, input, &e, &p, &pk, &info).is_err());
                }
                assert!(Impl
                    .finalize(&state, input, &b, &proof, &pk, &info)
                    .is_err());
            }
            // one proof for the whole batch
            let points = |l: &[Vec<u8>]| l.iter().map(|b| decode(b).unwrap()).collect::<Vec<_>>();
            let (b, e, k) = (
                points(&blinded),
                points(&evaluated),
                scalar(sk.as_bytes()).unwrap(),
            );
            let (k, c, d) = (k + tweak(&info).unwrap(), &e, &b);
            let public = generator() * k;
            let proof = prove(&k, &public, c, d, &scalar(&h("r")).unwrap()).unwrap();
            assert_eq!(proof, h("proof"));
            verify(&public, c, d, &proof).unwrap();
            assert!(verify(&generator(), c, d, &proof).is_err());
        }
    }
}
