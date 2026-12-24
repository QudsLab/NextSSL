//! SSKR, Sharded Secret Key Reconstruction (BCR-2020-011). Port of src/encoding.c of bc-sskr and of the sharing it
//! calls (bc-shamir: Shamir over GF(2^8) with an HMAC-SHA-256 digest share). A share is the serialized form of the
//! specification: 5 bytes of metadata and the value. A split makes one group (group threshold 1 of 1); shares of
//! several groups, made elsewhere, can be combined. Secrets have 16 to 32 bytes, an even number; at most 16 shares; one
//! of n is refused for n > 1, as upstream. Not constant time in the shape of the shares.

use hmac::{Hmac, KeyInit, Mac};
use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};

const MAX_N: usize = 16;
const SHARE: Len = Len::range(21, 37);
/// The x coordinates of the digest and of the secret.
const DIGEST: u8 = 254;
const SECRET: u8 = 255;

/// Product in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, without secret-dependent branches.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    for _ in 0..8 {
        r ^= a & (b & 1).wrapping_neg();
        a = (a << 1) ^ (0x1B & (a >> 7).wrapping_neg());
        b >>= 1;
    }
    r
}

/// `a^254`, the inverse of a nonzero element.
fn inv(a: u8) -> u8 {
    (0..6).fold(mul(a, a), |r, _| mul(mul(r, a), mul(r, a)))
}

/// The value at `x` of the polynomial through the points `(xs[i], ys[i])`, byte by byte.
fn interpolate(xs: &[u8], ys: &[&[u8]], x: u8) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0u8; ys[0].len()]);
    for (i, y) in ys.iter().enumerate() {
        let mut basis = 1;
        for (j, &xj) in xs.iter().enumerate() {
            if j != i {
                basis = mul(basis, mul(x ^ xj, inv(xs[i] ^ xj)));
            }
        }
        for (o, v) in out.iter_mut().zip(*y) {
            *o ^= mul(*v, basis);
        }
    }
    out
}

fn check(s: &[u8]) -> Result<()> {
    nextssl_core::check_len("secret", s.len(), 16, 32)?;
    if s.len() % 2 != 0 {
        return Err(Error::InvalidInput("the secret must have an even length"));
    }
    Ok(())
}

fn digest(random: &[u8], secret: &[u8]) -> Result<[u8; 4]> {
    let mut h =
        <Hmac<sha2::Sha256>>::new_from_slice(random).map_err(|_| Error::Backend("hmac key"))?;
    h.update(secret);
    let d = h.finalize().into_bytes();
    Ok([d[0], d[1], d[2], d[3]])
}

/// The secret of `t` or more values; every further share must lie on the same polynomial.
fn recover(t: usize, xs: &[u8], ys: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>> {
    let bad = Error::InvalidInput("the shares do not fit together");
    if xs.len() < t {
        return Err(Error::InvalidInput("too few shares"));
    }
    if t == 1 {
        return if ys.iter().all(|y| y == &ys[0]) {
            Ok(Zeroizing::new(ys[0].to_vec()))
        } else {
            Err(bad)
        };
    }
    let secret = interpolate(&xs[..t], &ys[..t], SECRET);
    let d = interpolate(&xs[..t], &ys[..t], DIGEST);
    let rest = (t..xs.len()).all(|i| interpolate(&xs[..t], &ys[..t], xs[i])[..] == *ys[i]);
    if !nextssl_core::ct_eq(&d[..4], &digest(&d[4..], &secret)?) || !rest {
        return Err(bad);
    }
    Ok(secret)
}

type Group<'a> = (u8, u8, Vec<u8>, Vec<&'a [u8]>);

struct Alg;

impl Threshold for Alg {
    fn max_parties(&self) -> usize {
        MAX_N
    }

    fn split(
        &self,
        secret: &[u8],
        t: usize,
        n: usize,
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<Share>> {
        nextssl_core::check_threshold(t, n, MAX_N)?;
        check(secret)?;
        if t == 1 && n > 1 {
            return Err(Error::InvalidInput("one of several shares is not allowed"));
        }
        let mut id = [0u8; 2];
        rng.fill(&mut id)?;
        let (mut xs, mut ys) = (Vec::new(), Vec::new());
        for i in 2..t {
            let mut y = Zeroizing::new(vec![0u8; secret.len()]);
            rng.fill(&mut y)?;
            xs.push(i as u8 - 2);
            ys.push(y);
        }
        if t > 1 {
            let mut d = Zeroizing::new(vec![0u8; secret.len()]);
            rng.fill(&mut d[4..])?;
            let tag = digest(&d[4..], secret)?;
            d[..4].copy_from_slice(&tag);
            xs.push(DIGEST);
            ys.push(d);
        }
        xs.push(SECRET);
        ys.push(Zeroizing::new(secret.to_vec()));
        let points: Vec<&[u8]> = ys.iter().map(|y| &y[..]).collect();
        (0..n as u8)
            .map(|i| {
                let y = interpolate(&xs, &points, i);
                let head = [id[0], id[1], 0, t as u8 - 1, i];
                Share::from_bytes(&Zeroizing::new([&head[..], &y].concat()), SHARE)
            })
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        let first = shares
            .first()
            .ok_or(Error::InvalidInput("no shares"))?
            .as_bytes();
        // group index, member threshold, member indices and values
        let mut groups: Vec<Group> = Vec::new();
        for s in shares {
            let s = s.as_bytes();
            SHARE.check("share", s.len())?;
            check(&s[5..])?;
            let (group, t, member) = (s[3] >> 4, (s[3] & 15) + 1, s[4]);
            if s.len() != first.len()
                || s[..3] != first[..3]
                || s[2] >> 4 > s[2] & 15
                || member > 15
                || group > s[2] & 15
            {
                return Err(Error::InvalidInput("the shares do not belong together"));
            }
            match groups.iter_mut().find(|g| g.0 == group) {
                None => groups.push((group, t, vec![member], vec![&s[5..]])),
                Some(g) if g.1 == t && !g.2.contains(&member) => {
                    g.2.push(member);
                    g.3.push(&s[5..]);
                }
                Some(_) => {
                    return Err(Error::InvalidInput("a repeated share or another threshold"))
                }
            }
        }
        // like upstream, a group with too few shares does not count
        groups.retain(|g| g.2.len() >= usize::from(g.1));
        let mut values = Vec::new();
        for g in &groups {
            values.push(recover(usize::from(g.1), &g.2, &g.3)?);
        }
        let xs: Vec<u8> = groups.iter().map(|g| g.0).collect();
        let ys: Vec<&[u8]> = values.iter().map(|v| &v[..]).collect();
        recover(usize::from(first[2] >> 4) + 1, &xs, &ys)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Threshold>> {
    Ok(Box::new(Alg))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn copy(s: &Share) -> Share {
        Share::from_bytes(s.as_bytes(), SHARE).unwrap()
    }

    /// Every t of n shares give the secret, fewer never do.
    #[test]
    fn every_subset() {
        for (t, n) in [(1, 1), (2, 3), (3, 5), (4, 4)] {
            for secret in [&b"sixteen byte key"[..], &[0u8; 32]] {
                let all = Alg.split(secret, t, n, &mut Stream(9)).unwrap();
                assert_eq!(all.len(), n);
                for m in 1u32..1 << n {
                    let some: Vec<Share> = (0..n)
                        .rev()
                        .filter(|i| m >> i & 1 == 1)
                        .map(|i| copy(&all[i]))
                        .collect();
                    match Alg.combine(&some) {
                        Ok(s) => assert_eq!(some.len() >= t, s[..] == *secret, "{t} {n} {m:b}"),
                        Err(_) => assert!(some.len() < t, "{t} {n} {m:b}"),
                    }
                }
            }
        }
    }

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The example of BCR-2020-011: two groups, 2 of 3 and 3 of 5, both needed.
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = &j["vectors"][0];
        let list = |i: &[usize]| {
            let s: Vec<Share> = i
                .iter()
                .map(|&i| Share::from_bytes(&unhex(&v["shares_hex"][i]), SHARE).unwrap())
                .collect();
            Alg.combine(&s)
        };
        for a in [&[0, 1][..], &[0, 2], &[2, 1], &[0, 1, 2]] {
            for b in [&[3, 4, 5][..], &[7, 5, 3], &[4, 6, 7], &[3, 4, 5, 6, 7]] {
                assert_eq!(list(&[a, b].concat()).unwrap()[..], unhex(&v["secret_hex"]));
            }
        }
        for i in [&[0, 1][..], &[0, 1, 3, 4], &[0, 3, 4, 5], &[0, 0, 3, 4, 5]] {
            assert!(list(i).is_err(), "{i:?}");
        }
    }

    #[test]
    fn errors() {
        assert!(Alg.split(&[1; 16], 1, 3, &mut Stream(1)).is_err());
        assert!(Alg.split(&[1; 17], 2, 3, &mut Stream(1)).is_err());
        assert!(Alg.split(&[1; 34], 2, 3, &mut Stream(1)).is_err());
        let all = Alg.split(&[1; 16], 2, 3, &mut Stream(1)).unwrap();
        let mut bad = all[1].as_bytes().to_vec();
        bad[9] ^= 1;
        assert!(Alg
            .combine(&[copy(&all[0]), Share::from_bytes(&bad, SHARE).unwrap()])
            .is_err());
    }
}
