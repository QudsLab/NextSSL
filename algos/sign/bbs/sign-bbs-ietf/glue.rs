//! BBS signature scheme of the CFRG draft, ciphersuite BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_. The scheme steps follow the
//! draft; the big-number or group arithmetic is the crate named in algo.toml. `sign` and `verify` of the registry sign
//! one message, with the header as context; `sign_messages`, `prove` and `verify_proof` handle lists of messages and
//! selective disclosure.

use ark_bls12_381::{g1, Bls12_381, Fq, Fr, G1Projective as P1, G2Projective as P2};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::{Pairing, PairingOutput},
    PrimeGroup,
};
use ark_ff::{field_hashers::HashToField, AdditiveGroup, BigInteger, Field as _, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};
use sha2::{Digest, Sha256};

const PK: Len = Len::fixed(96);
const SK: Len = Len::fixed(32);
const SIG: Len = Len::fixed(80);
const CTX: Len = Len::range(0, 1 << 16);
/// Ciphersuite id, CREATE_GENERATORS_ID and MAP_TO_SCALAR_ID.
const API: &str = "BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_";
/// The fixed point P1 of the ciphersuite.
const BASE: &str = "a8ce256102840821a3e94ea9025e4662b205762f9776b3a766c872b948f1fd225e7c59698588e70d11406d161b4e28c9";

/// expand_message_xmd with SHA-256 of RFC 9380.
fn expand(msg: &[u8], dst: &[u8], n: usize) -> Vec<u8> {
    let one = [dst.len() as u8];
    let hash = |parts: &[&[u8]]| -> [u8; 32] {
        let mut h = Sha256::new();
        parts.iter().chain(&[dst, &one]).for_each(|p| h.update(p));
        h.finalize().into()
    };
    let b0 = hash(&[&[0; 64], msg, &(n as u16).to_be_bytes(), &[0]]);
    let mut b = [0; 32];
    let mut out = Vec::new();
    for i in 1..=n.div_ceil(32) {
        let x: [u8; 32] = std::array::from_fn(|k| b[k] ^ b0[k]);
        b = hash(&[&x, &[i as u8]]);
        out.extend_from_slice(&b);
    }
    out.truncate(n);
    out
}

/// hash_to_field of RFC 9380 on top of [`expand`].
struct Field(Vec<u8>);

impl HashToField<Fq> for Field {
    fn new(dst: &[u8]) -> Self {
        Self(dst.to_vec())
    }

    fn hash_to_field<const N: usize>(&self, msg: &[u8]) -> [Fq; N] {
        let b = expand(msg, &self.0, 64 * N);
        std::array::from_fn(|i| Fq::from_be_bytes_mod_order(&b[64 * i..64 * i + 64]))
    }
}

fn dst(end: &str) -> Vec<u8> {
    [API, end].concat().into_bytes()
}

fn to_scalar(msg: &[u8], end: &str) -> Fr {
    Fr::from_be_bytes_mod_order(&expand(msg, &dst(end), 48))
}

fn scalars(msgs: &[&[u8]]) -> Vec<Fr> {
    msgs.iter()
        .map(|m| to_scalar(m, "MAP_MSG_TO_SCALAR_AS_HASH_"))
        .collect()
}

/// P1, Q1 and one generator per message.
fn generators(messages: usize) -> Result<Vec<P1>> {
    let hex = |i| u8::from_str_radix(&BASE[2 * i..2 * i + 2], 16).unwrap_or(0);
    let p1: [u8; 48] = std::array::from_fn(hex);
    let mut out = vec![point(&p1)?];
    let seed = dst("SIG_GENERATOR_SEED_");
    let mut v = expand(&dst("MESSAGE_GENERATOR_SEED"), &seed, 48);
    let bad = |_| Error::Backend("hash to curve");
    let h = MapToCurveBasedHasher::<P1, Field, WBMap<g1::Config>>::new(&dst("SIG_GENERATOR_DST_"))
        .map_err(bad)?;
    for i in 1..=messages as u64 + 1 {
        v.extend_from_slice(&i.to_be_bytes());
        v = expand(&v, &seed, 48);
        out.push(h.hash(&v).map_err(bad)?.into());
    }
    Ok(out)
}

fn oct(p: &impl CanonicalSerialize) -> Vec<u8> {
    let mut v = Vec::new();
    // writing to a vector cannot fail
    let _ = p.serialize_compressed(&mut v);
    v
}

fn point<T: CanonicalDeserialize + Zero>(b: &[u8]) -> Result<T> {
    match T::deserialize_compressed(b) {
        Ok(p) if !p.is_zero() => Ok(p),
        _ => Err(Error::InvalidInput("not a point of the group")),
    }
}

/// Scalars are big-endian on the wire and not zero.
fn number(s: &Fr) -> Vec<u8> {
    s.into_bigint().to_bytes_be()
}

fn read_number(b: &[u8]) -> Result<Fr> {
    let s = Fr::from_be_bytes_mod_order(b);
    if number(&s) != b || s == Fr::ZERO {
        return Err(Error::InvalidInput("not a scalar"));
    }
    Ok(s)
}

/// calculate_domain.
fn domain(pk: &[u8], g: &[P1], header: &[u8]) -> Fr {
    let mut b = pk.to_vec();
    b.extend_from_slice(&(g.len() as u64 - 2).to_be_bytes());
    g[1..].iter().for_each(|g| b.extend_from_slice(&oct(g)));
    b.extend_from_slice(API.as_bytes());
    b.extend_from_slice(&(header.len() as u64).to_be_bytes());
    b.extend_from_slice(header);
    to_scalar(&b, "H2S_")
}

fn commit(g: &[P1], domain: Fr, m: &[Fr]) -> P1 {
    g[0] + g[1] * domain + g[2..].iter().zip(m).map(|(g, m)| *g * m).sum::<P1>()
}

/// Sign of the draft: one signature over a list of messages.
pub fn sign_messages(sk: &[u8], header: &[u8], msgs: &[&[u8]]) -> Result<Vec<u8>> {
    let x = read_number(sk)?;
    let (m, g) = (scalars(msgs), generators(msgs.len())?);
    let d = domain(&oct(&(P2::generator() * x)), &g, header);
    let mut b = Zeroizing::new(sk.to_vec());
    m.iter()
        .chain(&[d])
        .for_each(|m| b.extend_from_slice(&number(m)));
    let e = to_scalar(&b, "H2S_");
    let i = (x + e).inverse().ok_or(Error::Backend("no inverse"))?;
    Ok([oct(&(commit(&g, d, &m) * i)), number(&e)].concat())
}

/// Verify of the draft.
pub fn verify_messages(pk: &[u8], header: &[u8], msgs: &[&[u8]], sig: &[u8]) -> Result<bool> {
    let w: P2 = point(pk)?;
    SIG.check("sig", sig.len())?;
    let (Ok(a), Ok(e)) = (point::<P1>(&sig[..48]), read_number(&sig[48..])) else {
        return Ok(false);
    };
    let g = generators(msgs.len())?;
    let b = commit(&g, domain(pk, &g, header), &scalars(msgs));
    Ok(
        Bls12_381::pairing(a, w) + Bls12_381::pairing(a * e - b, P2::generator())
            == PairingOutput::zero(),
    )
}

fn hidden(n: usize, shown: &[usize]) -> Result<Vec<usize>> {
    if shown.windows(2).any(|w| w[0] >= w[1]) || shown.last().is_some_and(|i| *i >= n) {
        return Err(Error::InvalidInput(
            "the indexes must be ascending and in range",
        ));
    }
    Ok((0..n).filter(|i| !shown.contains(i)).collect())
}

/// ProofChallengeCalculate.
fn challenge(shown: &[(usize, Fr)], points: &[P1; 5], domain: Fr, ph: &[u8]) -> Fr {
    let mut b = (shown.len() as u64).to_be_bytes().to_vec();
    for (i, m) in shown {
        b.extend_from_slice(&(*i as u64).to_be_bytes());
        b.extend_from_slice(&number(m));
    }
    points.iter().for_each(|p| b.extend_from_slice(&oct(p)));
    b.extend_from_slice(&number(&domain));
    b.extend_from_slice(&(ph.len() as u64).to_be_bytes());
    b.extend_from_slice(ph);
    to_scalar(&b, "H2S_")
}

/// ProofGen of the draft: proves a signature while showing only the messages at the (ascending) indexes `shown`.
pub fn prove(
    pk: &[u8],
    sig: &[u8],
    header: &[u8],
    ph: &[u8],
    msgs: &[&[u8]],
    shown: &[usize],
    rng: &mut dyn EntropySource,
) -> Result<Vec<u8>> {
    if !verify_messages(pk, header, msgs, sig)? {
        return Err(Error::InvalidInput("the signature is wrong"));
    }
    let (a, e) = (point::<P1>(&sig[..48])?, read_number(&sig[48..])?);
    let (m, g, rest) = (
        scalars(msgs),
        generators(msgs.len())?,
        hidden(msgs.len(), shown)?,
    );
    let mut r = Vec::new();
    for _ in 0..5 + rest.len() {
        let mut b = Zeroizing::new([0u8; 48]);
        rng.fill(&mut b[..])?;
        r.push(Fr::from_be_bytes_mod_order(&b[..]));
    }
    let dom = domain(pk, &g, header);
    let d = commit(&g, dom, &m) * r[1];
    let abar = a * (r[0] * r[1]);
    let bbar = d * r[0] - abar * e;
    let t1 = abar * r[2] + d * r[3];
    let t2 = d * r[4]
        + rest
            .iter()
            .zip(&r[5..])
            .map(|(j, r)| g[j + 2] * r)
            .sum::<P1>();
    let open: Vec<(usize, Fr)> = shown.iter().map(|i| (*i, m[*i])).collect();
    let c = challenge(&open, &[abar, bbar, d, t1, t2], dom, ph);
    let r3 = r[1].inverse().ok_or(Error::EntropyFailure("zero scalar"))?;
    let mut out = [oct(&abar), oct(&bbar), oct(&d)].concat();
    let mut put = |s: Fr| out.extend_from_slice(&number(&s));
    put(r[2] + e * c);
    put(r[3] - r[0] * c);
    put(r[4] - r3 * c);
    rest.iter()
        .zip(&r[5..])
        .for_each(|(j, r)| put(m[*j] * c + r));
    put(c);
    Ok(out)
}

/// ProofVerify of the draft: `shown` are the disclosed messages with their (ascending) indexes.
pub fn verify_proof(
    pk: &[u8],
    header: &[u8],
    ph: &[u8],
    shown: &[(usize, &[u8])],
    proof: &[u8],
) -> Result<bool> {
    let w: P2 = point(pk)?;
    if proof.len() < 272 || proof.len() % 32 != 16 {
        return Ok(false);
    }
    let (points, numbers) = proof.split_at(144);
    let (Ok(p), Ok(s)) = (
        points
            .chunks(48)
            .map(point::<P1>)
            .collect::<Result<Vec<_>>>(),
        numbers
            .chunks(32)
            .map(read_number)
            .collect::<Result<Vec<_>>>(),
    ) else {
        return Ok(false);
    };
    let (abar, bbar, d, u) = (p[0], p[1], p[2], s.len() - 4);
    let c = s[u + 3];
    let Ok(rest) = hidden(
        u + shown.len(),
        &shown.iter().map(|s| s.0).collect::<Vec<_>>(),
    ) else {
        return Ok(false);
    };
    let g = generators(u + shown.len())?;
    let dom = domain(pk, &g, header);
    let open: Vec<(usize, Fr)> = shown.iter().map(|(i, m)| (*i, scalars(&[m])[0])).collect();
    let t1 = bbar * c + abar * s[0] + d * s[1];
    let bv = g[0] + g[1] * dom + open.iter().map(|(i, m)| g[i + 2] * m).sum::<P1>();
    let t2 = bv * c
        + d * s[2]
        + rest
            .iter()
            .zip(&s[3..])
            .map(|(j, m)| g[j + 2] * m)
            .sum::<P1>();
    if challenge(&open, &[abar, bbar, d, t1, t2], dom, ph) != c {
        return Ok(false);
    }
    Ok(Bls12_381::pairing(abar, w) == Bls12_381::pairing(bbar, P2::generator()))
}

struct S;

impl Sign for S {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(PK),
            sk: Some(SK),
            sig: Some(SIG),
            seed: Some(Len::fixed(0)),
            ctx: Some(CTX),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let mut b = Zeroizing::new([0u8; 64]);
        rng.fill(&mut b[..])?;
        let x = Fr::from_be_bytes_mod_order(&b[..]);
        let sk = Zeroizing::new(number(&x));
        read_number(&sk)?;
        Ok((
            PublicKey::from_bytes(&oct(&(P2::generator() * x)), PK)?,
            PrivateKey::from_bytes(&sk, SK)?,
        ))
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        _rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        SK.check("sk", sk.len())?;
        CTX.check("ctx", ctx.len())?;
        Signature::from_vec(sign_messages(sk.as_bytes(), ctx, &[msg])?, SIG)
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        PK.check("pk", pk.len())?;
        CTX.check("ctx", ctx.len())?;
        verify_messages(pk.as_bytes(), ctx, &[msg], sig.as_bytes())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn signature(pk: &str, sk: &str, header: &str, msgs: &[&str], sig: &str, good: bool) {
        let m: Vec<Vec<u8>> = msgs.iter().map(|m| hex(m)).collect();
        let m: Vec<&[u8]> = m.iter().map(|m| &m[..]).collect();
        assert_eq!(
            verify_messages(&hex(pk), &hex(header), &m, &hex(sig)).unwrap_or(false),
            good,
            "{sig}"
        );
        if good {
            assert_eq!(sign_messages(&hex(sk), &hex(header), &m).unwrap(), hex(sig));
        }
    }

    /// The `mocked random scalars` of the draft.
    struct Mocked(Vec<u8>);
    impl EntropySource for Mocked {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            out.copy_from_slice(&self.0.drain(..out.len()).collect::<Vec<_>>());
            Ok(())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn proof(
        pk: &str,
        sig: &str,
        header: &str,
        ph: &str,
        msgs: &[&str],
        shown: &[usize],
        want: &str,
        good: bool,
    ) {
        let m: Vec<Vec<u8>> = msgs.iter().map(|m| hex(m)).collect();
        let m: Vec<&[u8]> = m.iter().map(|m| &m[..]).collect();
        let open: Vec<(usize, &[u8])> = shown.iter().map(|i| (*i, m[*i])).collect();
        assert_eq!(
            verify_proof(&hex(pk), &hex(header), &hex(ph), &open, &hex(want)).unwrap_or(false),
            good,
            "{want}"
        );
        if good {
            let n = 5 + msgs.len() - shown.len();
            let mut rng = Mocked(expand(&hex("332e313431353932363533353839373933323338343632363433333833323739"), &hex("4242535f424c53313233383147315f584d443a5348412d3235365f535357555f524f5f4832475f484d32535f4d4f434b5f52414e444f4d5f5343414c4152535f4453545f"), 48 * n));
            assert_eq!(
                prove(
                    &hex(pk),
                    &hex(sig),
                    &hex(header),
                    &hex(ph),
                    &m,
                    shown,
                    &mut rng
                )
                .unwrap(),
                hex(want)
            );
        }
    }

    /// Signature fixtures of the draft.
    #[test]
    fn signature_fixtures() {
        // valid single message signature
        signature("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc", "11223344556677889900aabbccddeeff", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02"], "84773160b824e194073a57493dac1a20b667af70cd2352d8af241c77658da5253aa8458317cca0eae615690d55b1f27164657dcafee1d5c1973947aa70e2cfbb4c892340be5969920d0916067b4565a0", true);
        // invalid single message signature (modified message)
        signature("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc", "11223344556677889900aabbccddeeff", &[""], "84773160b824e194073a57493dac1a20b667af70cd2352d8af241c77658da5253aa8458317cca0eae615690d55b1f27164657dcafee1d5c1973947aa70e2cfbb4c892340be5969920d0916067b4565a0", false);
        // invalid single message signature (extra unsigned message)
        signature("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc", "11223344556677889900aabbccddeeff", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80"], "84773160b824e194073a57493dac1a20b667af70cd2352d8af241c77658da5253aa8458317cca0eae615690d55b1f27164657dcafee1d5c1973947aa70e2cfbb4c892340be5969920d0916067b4565a0", false);
        // valid multi-message signature
        signature("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc", "11223344556677889900aabbccddeeff", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", true);
        // invalid multi-message signature (missing messages)
        signature("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc", "11223344556677889900aabbccddeeff", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80"], "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", false);
        // invalid multi-message signature (re-ordered messages)
        signature("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc", "11223344556677889900aabbccddeeff", &["", "96012096", "ac55fb33a75909ed", "d183ddc6e2665aa4e2f088af", "515ae153e22aae04ad16f759e07237b4", "496694774c5604ab1b2544eababcf0f53278ff50", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02"], "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", false);
        // invalid multi-message signature (wrong public key)
        signature("b064bd8d1ba99503cbb7f9d7ea00bce877206a85b1750e5583dd9399828a4d20610cb937ea928d90404c239b2835ffb104220a9c66a4c9ed3b54c0cac9ea465d0429556b438ceefb59650ddf67e7a8f103677561b7ef7fe3c3357ec6b94d41c6", "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc", "11223344556677889900aabbccddeeff", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", false);
        // invalid multi-message signature (different header)
        signature("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc", "ffeeddccbbaa00998877665544332211", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", false);
        // invalid multi-message signature (re-ordered(randomly shuffled) messages)
        signature("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc", "11223344556677889900aabbccddeeff", &["ac55fb33a75909ed", "", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "d183ddc6e2665aa4e2f088af", "9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "96012096", "515ae153e22aae04ad16f759e07237b4", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50"], "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", false);
        // valid multi-message signature, no header
        signature("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "60e55110f76883a13d030b2f6bd11883422d5abde717569fc0731f51237169fc", "", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], "8c87e2080859a97299c148427cd2fcf390d24bea850103a9748879039262ecf4f42206f6ef767f298b6a96b424c1e86c26f8fba62212d0e05b95261c2cc0e5fdc63a32731347e810fd12e9c58355aa0d", true);
    }

    /// Proof fixtures of the draft.
    #[test]
    fn proof_fixtures() {
        // valid single message signature, single-message revealed proof
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "84773160b824e194073a57493dac1a20b667af70cd2352d8af241c77658da5253aa8458317cca0eae615690d55b1f27164657dcafee1d5c1973947aa70e2cfbb4c892340be5969920d0916067b4565a0", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02"], &[0], "94916292a7a6bade28456c601d3af33fcf39278d6594b467e128a3f83686a104ef2b2fcf72df0215eeaf69262ffe8194a19fab31a82ddbe06908985abc4c9825788b8a1610942d12b7f5debbea8985296361206dbace7af0cc834c80f33e0aadaeea5597befbb651827b5eed5a66f1a959bb46cfd5ca1a817a14475960f69b32c54db7587b5ee3ab665fbd37b506830a49f21d592f5e634f47cee05a025a2f8f94e73a6c15f02301d1178a92873b6e8634bafe4983c3e15a663d64080678dbf29417519b78af042be2b3e1c4d08b8d520ffab008cbaaca5671a15b22c239b38e940cfeaa5e72104576a9ec4a6fad78c532381aeaa6fb56409cef56ee5c140d455feeb04426193c57086c9b6d397d9418", true);
        // valid multi-message signature, all messages revealed proof
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], "b1f468aec2001c4f54cb56f707c6222a43e5803a25b2253e67b2210ab2ef9eab52db2d4b379935c4823281eaf767fd37b08ce80dc65de8f9769d27099ae649ad4c9b4bd2cc23edcba52073a298087d2495e6d57aaae051ef741adf1cbce65c64a73c8c97264177a76c4a03341956d2ae45ed3438ce598d5cda4f1bf9507fecef47855480b7b30b5e4052c92a4360110c67327365763f5aa9fb85ddcbc2975449b8c03db1216ca66b310f07d0ccf12ab460cdc6003b677fed36d0a23d0818a9d4d098d44f749e91008cf50e8567ef936704c8277b7710f41ab7e6e16408ab520edc290f9801349aee7b7b4e318e6a76e028e1dea911e2e7baec6a6a174da1a22362717fbae1cd961d7bf4adce1d31c2ab", true);
        // valid multi-message signature, multiple messages revealed proof
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a", true);
        // invalid multi-message signature, all messages revealed proof (different presentation header)
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "011594ba7f95b3b470ea4102dd5899de3a042e5104d3ea01d15e6780d831d2be", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a", false);
        // invalid multi-message signature, all messages revealed proof (wrong public key)
        proof("b064bd8d1ba99503cbb7f9d7ea00bce877206a85b1750e5583dd9399828a4d20610cb937ea928d90404c239b2835ffb104220a9c66a4c9ed3b54c0cac9ea465d0429556b438ceefb59650ddf67e7a8f103677561b7ef7fe3c3357ec6b94d41c6", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a", false);
        // invalid multi-message signature, all messages revealed proof (modified messages)
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["7385ee1a722e00e173b4cdb1c1e0c3fb379403a31b337d3778c447d9da664ac876b0f7c5587d9e994c51f9e2b6de09c0f1d0f3b39b275a96da4926c22e55166998b8c4e90372820c007ceb27bd34ec4ebfab63fea4dcc88d95f58b25ffd35b041f3fe994", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a", false);
        // invalid multi-message signature, all messages revealed proof (extra message un-revealed in proof)
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", "", ""], &[0, 2, 4, 6, 9], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a", false);
        // invalid multi-message signature, all messages revealed proof (extra message invalid message un-revealed in proof)
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", "", "96012096"], &[0, 2, 4, 6, 9], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a", false);
        // invalid multi-message signature, all messages revealed proof (missing message revealed in proof)
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 6], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a", false);
        // invalid multi-message signature, all messages revealed proof (re-ordered messages)
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[4, 2, 4, 6], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a", false);
        // invalid multi-message signature, all messages revealed proof (extra valid message, modified total message count)
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", "", ""], &[0, 2, 4, 6, 9], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a", false);
        // invalid multi-message signature, all messages revealed proof (truncated proof, one less undisclosed message)
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870", false);
        // invalid multi-message signature, all messages revealed proof (different header)
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "ffeeddccbbaa00998877665544332211", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac481356918cd38025d86b28650e909defe9604a7259f44386b861608be742af7775a2e71a6070e5836f5f54dc43c60096834a5b6da295bf8f081f72b7cdf7f3b4347fb3ff19edaa9e74055c8ba46dbcb7594fb2b06633bb5324192eb9be91be0d33e453b4d3127459de59a5e2193c900816f049a02cb9127dac894418105fa1641d5a206ec9c42177af9316f433417441478276ca0303da8f941bf2e0222a43251cf5c2bf6eac1961890aa740534e519c1767e1223392a3a286b0f4d91f7f25217a7862b8fcc1810cdcfddde2a01c80fcc90b632585fec12dc4ae8fea1918e9ddeb9414623a457e88f53f545841f9d5dcb1f8e160d1560770aa79d65e2eca8edeaecb73fb7e995608b820c4a64de6313a370ba05dc25ed7c1d185192084963652f2870341bdaa4b1a37f8c06348f38a4f80c5a2650a21d59f09e8305dcd3fc3ac30e2a", false);
        // valid multi-message signature, multiple messages revealed proof, no header
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8c87e2080859a97299c148427cd2fcf390d24bea850103a9748879039262ecf4f42206f6ef767f298b6a96b424c1e86c26f8fba62212d0e05b95261c2cc0e5fdc63a32731347e810fd12e9c58355aa0d", "", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "81925c2e525d9fbb0ba95b438b5a13fff5874c7c0515c193628d7d143ddc3bb487771ad73658895997a88dd5b254ed29abc019bfca62c09b8dafb37e5f09b1d380e084ec3623d071ec38d6b8602af93aa0ddbada307c9309cca86be16db53dc7ac310574f509c712bb1a181d64ea3c1ee075c018a2bc773e2480b5c033ccb9bfea5af347a88ab83746c9342ba76db3675ff70ce9006d166fd813a81b448a632216521c864594f3f92965974914992f8d1845230915b11680cf44b25886c5670904ac2d88255c8c31aea7b072e9c4eb7e4c3fdd38836ae9d2e9fa271c8d9fd42f669a9938aeeba9d8ae613bf11f489ce947616f5cbaee95511dfaa5c73d85e4ddd2f29340f821dc2fb40db3eae5f5bc08467eb195e38d7d436b63e556ea653168282a23b53d5792a107f85b1203f82aab46f6940650760e5b320261ffc0ca5f15917b51e7d2ad4bcbec94de792e229db663abff23af392a5e73ce115c27e8492ec24a0815091c69874dbd9dae2d2eed000810c748a798a78a804a39034c6e745cee455812cc982eea7105948b2cb55b82278a77237fcbec4748e2d2255af0994dd09dba8ac60515a39b24632a2c1c840c4a70506add5b2eb0be9ff66e3ea8deae666f198edfbb1391c6834e6df4f1026d", true);
        // valid multi-message signature, multiple messages revealed proof, no presentation header
        proof("a820f230f6ae38503b86c70dc50b61c58a77e45c39ab25c0652bbaa8fa136f2851bd4781c9dcde39fc9d1d52c9e60268061e7d7632171d91aa8d460acee0e96f1e7c4cfb12d3ff9ab5d5dc91c277db75c845d649ef3c4f63aebc364cd55ded0c", "8339b285a4acd89dec7777c09543a43e3cc60684b0a6f8ab335da4825c96e1463e28f8c5f4fd0641d19cec5920d3a8ff4bedb6c9691454597bbd298288abed3632078557b2ace7d44caed846e1a0a1e8", "11223344556677889900aabbccddeeff", "", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "a2ed608e8e12ed21abc2bf154e462d744a367c7f1f969bdbf784a2a134c7db2d340394223a5397a3011b1c340ebc415199462ba6f31106d8a6da8b513b37a47afe93c9b3474d0d7a354b2edc1b88818b063332df774c141f7a07c48fe50d452f897739228c88afc797916dca01e8f03bd9c5375c7a7c59996e514bb952a436afd24457658acbaba5ddac2e693ac48135672556358e78b5398f1a547a2a98dfe16230f244ba742dea737e4f810b4d94e03ac068ef840aaadf12b2ed51d3fb774c2a0a620019fd1f39c52c6f89a0e6067e3039413a91129791b2af215a82ad2356b6bc305c1d7a828fe519619dd026eaaf07ea81cee52b21aab3e8320519bf37c2bb228a8b580f899d84327bdc5e84a66000e8bac17d2fa039bb2246c8eacc623ccd9eb26e184a96a9e3a6702e1dbafe194772394b05251f72bcd2d20f542b15b2406f899791f6f285c7b469e7c7b9624147f305c38c903273a949f6e85b9774aeeccfafa432e2cdd7c8f97d1687741ed30d725444428dd87d9884711d9a46baaf0c04b03a2a228b7033be0841880134b03b15f698756eca5f37503a0411a9586d3027a8b8b9118e95a9949b2719e85e4a669d9e4b7bb6d4544c8cc558c30d79f9c85a87e1a95611400b7c7dac5673d800", true);
    }
}
