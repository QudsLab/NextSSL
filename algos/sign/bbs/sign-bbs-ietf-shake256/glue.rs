//! BBS signature scheme of the CFRG draft, ciphersuite BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_. The scheme steps follow
//! the draft; the big-number or group arithmetic is the crate named in algo.toml. `sign` and `verify` of the registry
//! sign one message, with the header as context; `sign_messages`, `prove` and `verify_proof` handle lists of messages
//! and selective disclosure.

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
use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

const PK: Len = Len::fixed(96);
const SK: Len = Len::fixed(32);
const SIG: Len = Len::fixed(80);
const CTX: Len = Len::range(0, 1 << 16);
/// Ciphersuite id, CREATE_GENERATORS_ID and MAP_TO_SCALAR_ID.
const API: &str = "BBS_BLS12381G1_XOF:SHAKE-256_SSWU_RO_H2G_HM2S_";
/// The fixed point P1 of the ciphersuite.
const BASE: &str = "8929dfbc7e6642c4ed9cba0856e493f8b9d7d5fcb0c31ef8fdcd34d50648a56c795e106e9eada6e0bda386b414150755";

/// expand_message_xof with SHAKE256 of RFC 9380.
fn expand(msg: &[u8], dst: &[u8], n: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    for p in [msg, &(n as u16).to_be_bytes(), dst, &[dst.len() as u8]] {
        h.update(p);
    }
    let mut out = vec![0; n];
    h.finalize_xof().read(&mut out);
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
            let mut rng = Mocked(expand(&hex("332e313431353932363533353839373933323338343632363433333833323739"), &hex("4242535f424c53313233383147315f584f463a5348414b452d3235365f535357555f524f5f4832475f484d32535f4d4f434b5f52414e444f4d5f5343414c4152535f4453545f"), 48 * n));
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
        signature("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "2eee0f60a8a3a8bec0ee942bfd46cbdae9a0738ee68f5a64e7238311cf09a079", "11223344556677889900aabbccddeeff", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02"], "b9a622a4b404e6ca4c85c15739d2124a1deb16df750be202e2430e169bc27fb71c44d98e6d40792033e1c452145ada95030832c5dc778334f2f1b528eced21b0b97a12025a283d78b7136bb9825d04ef", true);
        // invalid single message signature (modified message)
        signature("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "2eee0f60a8a3a8bec0ee942bfd46cbdae9a0738ee68f5a64e7238311cf09a079", "11223344556677889900aabbccddeeff", &[""], "b9a622a4b404e6ca4c85c15739d2124a1deb16df750be202e2430e169bc27fb71c44d98e6d40792033e1c452145ada95030832c5dc778334f2f1b528eced21b0b97a12025a283d78b7136bb9825d04ef", false);
        // invalid single message signature (extra unsigned message)
        signature("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "2eee0f60a8a3a8bec0ee942bfd46cbdae9a0738ee68f5a64e7238311cf09a079", "11223344556677889900aabbccddeeff", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80"], "b9a622a4b404e6ca4c85c15739d2124a1deb16df750be202e2430e169bc27fb71c44d98e6d40792033e1c452145ada95030832c5dc778334f2f1b528eced21b0b97a12025a283d78b7136bb9825d04ef", false);
        // valid multi-message signature
        signature("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "2eee0f60a8a3a8bec0ee942bfd46cbdae9a0738ee68f5a64e7238311cf09a079", "11223344556677889900aabbccddeeff", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", true);
        // invalid multi-message signature (missing messages)
        signature("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "2eee0f60a8a3a8bec0ee942bfd46cbdae9a0738ee68f5a64e7238311cf09a079", "11223344556677889900aabbccddeeff", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80"], "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", false);
        // invalid multi-message signature (re-ordered messages)
        signature("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "2eee0f60a8a3a8bec0ee942bfd46cbdae9a0738ee68f5a64e7238311cf09a079", "11223344556677889900aabbccddeeff", &["", "96012096", "ac55fb33a75909ed", "d183ddc6e2665aa4e2f088af", "515ae153e22aae04ad16f759e07237b4", "496694774c5604ab1b2544eababcf0f53278ff50", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02"], "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", false);
        // invalid multi-message signature (wrong public key)
        signature("b24c723803f84e210f7a95f6265c5cbfa4ecc51488bf7acf24b921807801c0798b725b9a2dcfa29953efcdfef03328720196c78b2e613727fd6e085302a0cc2d8d7e1d820cf1d36b20e79eee78c13a1a5da51a298f1aef86f07bc33388f089d8", "2eee0f60a8a3a8bec0ee942bfd46cbdae9a0738ee68f5a64e7238311cf09a079", "11223344556677889900aabbccddeeff", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", false);
        // invalid multi-message signature (different header)
        signature("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "2eee0f60a8a3a8bec0ee942bfd46cbdae9a0738ee68f5a64e7238311cf09a079", "ffeeddccbbaa00998877665544332211", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", false);
        // invalid multi-message signature (re-ordered(randomly shuffled) messages)
        signature("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "2eee0f60a8a3a8bec0ee942bfd46cbdae9a0738ee68f5a64e7238311cf09a079", "11223344556677889900aabbccddeeff", &["", "96012096", "496694774c5604ab1b2544eababcf0f53278ff50", "9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "ac55fb33a75909ed", "d183ddc6e2665aa4e2f088af", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "515ae153e22aae04ad16f759e07237b4"], "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", false);
        // valid multi-message signature, no header
        signature("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "2eee0f60a8a3a8bec0ee942bfd46cbdae9a0738ee68f5a64e7238311cf09a079", "", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], "88beeb970f803160d3058eacde505207c576a8c9e4e5dc7c5249cbcf2a046c15f8df047031eef3436e04b779d92a9cdb1fe4c6cc035ba1634f1740f9dd49816d3ca745ecbe39f655ea61fb700137fded", true);
    }

    /// Proof fixtures of the draft.
    #[test]
    fn proof_fixtures() {
        // valid single message signature, single-message revealed proof
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "b9a622a4b404e6ca4c85c15739d2124a1deb16df750be202e2430e169bc27fb71c44d98e6d40792033e1c452145ada95030832c5dc778334f2f1b528eced21b0b97a12025a283d78b7136bb9825d04ef", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02"], &[0], "89e4ab0c160880e0c2f12a754b9c051ed7f5fccfee3d5cbbb62e1239709196c737fff4303054660f8fcd08267a5de668a2e395ebe8866bdcb0dff9786d7014fa5e3c8cf7b41f8d7510e27d307f18032f6b788e200b9d6509f40ce1d2f962ceedb023d58ee44d660434e6ba60ed0da1a5d2cde031b483684cd7c5b13295a82f57e209b584e8fe894bcc964117bf3521b43d8e2eb59ce31f34d68b39f05bb2c625e4de5e61e95ff38bfd62ab07105d016414b45b01625c69965ad3c8a933e7b25d93daeb777302b966079827a99178240e6c3f13b7db2fb1f14790940e239d775ab32f539bdf9f9b582b250b05882996832652f7f5d3b6e04744c73ada1702d6791940ccbd75e719537f7ace6ee817298d", true);
        // valid multi-message signature, all messages revealed proof
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], "91b0f598268c57b67bc9e55327c3c2b9b1654be89a0cf963ab392fa9e1637c565241d71fd6d7bbd7dfe243de85a9bac8b7461575c1e13b5055fed0b51fd0ec1433096607755b2f2f9ba6dc614dfa456916ca0d7fc6482b39c679cfb747a50ea1b3dd7ed57aaadc348361e2501a17317352e555a333e014e8e7d71eef808ae4f8fbdf45cd19fde45038bb310d5135f5205fc550b077e381fb3a3543dca31a0d8bba97bc0b660a5aa239eb74921e184aa3035fa01eaba32f52029319ec3df4fa4a4f716edb31a6ce19a19dbb971380099345070bd0fdeecf7c4774a33e0a116e069d5e215992fb637984802066dee6919146ae50b70ea52332dfe57f6e05c66e99f1764d8b890d121d65bfcc2984886ee0", true);
        // valid multi-message signature, multiple messages revealed proof
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d11bc325464a71cd7aacc2d956a811aaff13ea4c35cef7842b656e8ba4758e7558", true);
        // invalid multi-message signature, all messages revealed proof (different presentation header)
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "011594ba7f95b3b470ea4102dd5899de3a042e5104d3ea01d15e6780d831d2be", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d11bc325464a71cd7aacc2d956a811aaff13ea4c35cef7842b656e8ba4758e7558", false);
        // invalid multi-message signature, all messages revealed proof (wrong public key)
        proof("b24c723803f84e210f7a95f6265c5cbfa4ecc51488bf7acf24b921807801c0798b725b9a2dcfa29953efcdfef03328720196c78b2e613727fd6e085302a0cc2d8d7e1d820cf1d36b20e79eee78c13a1a5da51a298f1aef86f07bc33388f089d8", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d11bc325464a71cd7aacc2d956a811aaff13ea4c35cef7842b656e8ba4758e7558", false);
        // invalid multi-message signature, all messages revealed proof (modified messages)
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["b3e4043a1e148028b85dfbf39d1e44d7bfc8277fd310aeda5deb4a6eb7b3d1293c86788288e86b1819caa0b11a4f2c6330abda72b1bcb082d660dc78b5271f6a047bb96c250f2ca877cc72464d363c3bd0bfc4d4b4de7233419234e94f16ec24359e13b6", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d11bc325464a71cd7aacc2d956a811aaff13ea4c35cef7842b656e8ba4758e7558", false);
        // invalid multi-message signature, all messages revealed proof (extra message un-revealed in proof)
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", "", ""], &[0, 2, 4, 6, 9], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d11bc325464a71cd7aacc2d956a811aaff13ea4c35cef7842b656e8ba4758e7558", false);
        // invalid multi-message signature, all messages revealed proof (extra message invalid message un-revealed in proof)
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", "", "96012096"], &[0, 2, 4, 6, 9], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d11bc325464a71cd7aacc2d956a811aaff13ea4c35cef7842b656e8ba4758e7558", false);
        // invalid multi-message signature, all messages revealed proof (missing message revealed in proof)
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 6], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d11bc325464a71cd7aacc2d956a811aaff13ea4c35cef7842b656e8ba4758e7558", false);
        // invalid multi-message signature, all messages revealed proof (re-ordered messages)
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[4, 2, 4, 6], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d11bc325464a71cd7aacc2d956a811aaff13ea4c35cef7842b656e8ba4758e7558", false);
        // invalid multi-message signature, all messages revealed proof (extra valid message, modified total message count)
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", "", ""], &[0, 2, 4, 6, 9], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d11bc325464a71cd7aacc2d956a811aaff13ea4c35cef7842b656e8ba4758e7558", false);
        // invalid multi-message signature, all messages revealed proof (truncated proof, one less undisclosed message)
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d1", false);
        // invalid multi-message signature, all messages revealed proof (different header)
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "ffeeddccbbaa00998877665544332211", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af356dd39bf8bcbfd41bf95d913f4c9b2979e1ed2ca10ac7e881bb6a271722549681e398d29e9ba4eac8848b168eddd5e4acec7df4103e2ed165e6e32edc80f0a3b28c36fb39ca19b4b8acee570deadba2da9ec20d1f236b571e0d4c2ea3b826fe924175ed4dfffbf18a9cfa98546c241efb9164c444d970e8c89849bc8601e96cf228fdefe38ab3b7e289cac859e68d9cbb0e648faf692b27df5ff6539c30da17e5444a65143de02ca64cee7b0823be65865cdc310be038ec6b594b99280072ae067bad1117b0ff3201a5506a8533b925c7ffae9cdb64558857db0ac5f5e0f18e750ae77ec9cf35263474fef3f78138c7a1ef5cfbc878975458239824fad3ce05326ba3969b1f5451bd82bd1f8075f3d32ece2d61d89a064ab4804c3c892d651d11bc325464a71cd7aacc2d956a811aaff13ea4c35cef7842b656e8ba4758e7558", false);
        // valid multi-message signature, multiple messages revealed proof, no header
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "88beeb970f803160d3058eacde505207c576a8c9e4e5dc7c5249cbcf2a046c15f8df047031eef3436e04b779d92a9cdb1fe4c6cc035ba1634f1740f9dd49816d3ca745ecbe39f655ea61fb700137fded", "", "bed231d880675ed101ead304512e043ade9958dd0241ea70b4b3957fba941501", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "8ac336eea1d278656372d9914483c3d3b3069dfa4a7862293ac021dfeeebca93cadd7eb2b818f7b89719cdeffa5aa85989a7d691be11b1929a2bf089bfe9f2adc2c06788edc30585546efb74877f34ad91f0d6923b4ed7a53c49051dda8d056a95644ee738810772d90c1033f1dfe45c0b1b453d131170aafa8a99f812f3b90a5d1d9e6bd05a4dee6a50dd277ffc646f2429372f3ad9d5946ffeb53f24d41ffcc83c32cbb68afc9b6e0b64eebd24c69c6a7bd3bca8a6394ed8ae315abd555a6996f34d9da7680447947b3f35f54c38b562e990ee4d17a21569af4fc02f2991e6db78cc32d3ef9f6069fc5c2d47c8d8ff116dfb8a59641641961b854427f67649df14ab6e63f2d0d2a0cba2b2e1e835d20cd45e41f274532e9d50f31a690e5fef1c1456b65c668b80d8ec17b09bd5fb3b2c4edd6d6f5f790a5d6da22eb9a1aa2196d1a607f3c753813ba2bc6ece15d35263218fc7667c5f0fabfffe74745a8000e0415c8dafd5654ce6850ac2c6485d02433fdaebd9993f8b86a2eebb3beb10b4cc7735330384a3f4dfd4d5b21998ad0227b37e736cf9c144a0386f28cccf27a01e50aab45dda8275eb877728e77d2055309dba8c6604e7cff0d2c46ce6026b8e232c192955f909da6e47c2130c7e3f4f", true);
        // valid multi-message signature, multiple messages revealed proof, no presentation header
        proof("92d37d1d6cd38fea3a873953333eab23a4c0377e3e049974eb62bd45949cdeb18fb0490edcd4429adff56e65cbce42cf188b31bddbd619e419b99c2c41b38179eb001963bc3decaae0d9f702c7a8c004f207f46c734a5eae2e8e82833f3e7ea5", "956a3427b1b8e3642e60e6a7990b67626811adeec7a0a6cb4f770cdd7c20cf08faabb913ac94d18e1e92832e924cb6e202912b624261fc6c59b0fea801547f67fb7d3253e1e2acbcf90ef59a6911931e", "11223344556677889900aabbccddeeff", "", &["9872ad089e452c7b6e283dfac2a80d58e8d0ff71cc4d5e310a1debdda4a45f02", "c344136d9ab02da4dd5908bbba913ae6f58c2cc844b802a6f811f5fb075f9b80", "7372e9daa5ed31e6cd5c825eac1b855e84476a1d94932aa348e07b73", "77fe97eb97a1ebe2e81e4e3597a3ee740a66e9ef2412472c", "496694774c5604ab1b2544eababcf0f53278ff50", "515ae153e22aae04ad16f759e07237b4", "d183ddc6e2665aa4e2f088af", "ac55fb33a75909ed", "96012096", ""], &[0, 2, 4, 6], "b1f8bf99a11c39f04e2a032183c1ead12956ad322dd06799c50f20fb8cf6b0ac279210ef5a2920a7be3ec2aa0911ace7b96811a98f3c1cceba4a2147ae763b3ba036f47bc21c39179f2b395e0ab1ac49017ea5b27848547bedd27be481c1dfc0b73372346feb94ab16189d4c525652b8d3361bab43463700720ecfb0ee75e595ea1b13330615011050a0dfcffdb21af33fda9e14ba4cc0fcad8015bce3fecc4704799bef9924ab19688fc04f760c4da35017072a3e295788eff1b0dc2311bb199c186f86ea0540379d5a2ac8b7bd02d22487f2acc0e299115e16097b970badea802752a6fcb56cfbbcc2569916a8d3fe6d2d0fb1ae801cfc5ce056699adf23e3cd16b1fdf197deac099ab093da049a5b4451d038c71b7cc69e8390967594f6777a855c7f5d301f0f0573211ac85e2e165ea196f78c33f54092645a51341b777f0f5342301991f3da276c04b0224f7308090ae0b290d428a0570a71605a27977e7daf01d42dfbdcec252686c3060a73d81f6e151e23e3df2473b322da389f15a55cb2cd8a2bf29ef0d83d4876117735465fae956d8df56ec9eb0e4748ad3ef5587797368c51a0ccd67eb6da38602a1c2d4fd411214efc6932334ba0bcbf562626e7c0e1ae0db912c28d99f194fa3cd3a2", true);
    }
}
