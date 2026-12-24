//! McEliece-Sarwate Reed-Solomon ramp sharing (1981): the secret fills all t coefficients. Adapter to secret-sharing-rs
//! 0.6.0, module `ramp`; no scheme step is implemented here. Secrets of 1 to 64 bytes get a 1 byte in front (it keeps
//! the length) and become numbers modulo 2^521 - 1. A share is t, n, the 1-based index and the numbers of the scheme,
//! 66 bytes each, big-endian. No randomness is used and single shares give partial information: a building block, not a
//! hiding scheme. The randomness is the crate's ChaCha20 generator seeded with 32 bytes of the caller's entropy source.
//! Not constant time; t must be at least 2.

use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};
use secret_sharing::{ramp, BigUint, ChaCha20Rng, PrimeField, Share as Share0};

const MAX_N: usize = 255;
const SECRET_MAX: usize = 64;
/// Bytes of one number inside a share.
const W: usize = 66;
const SHARE: Len = Len::range(3, 1 << 20);

fn field() -> PrimeField {
    PrimeField::new(secret_sharing::mersenne521())
}

fn pad(s: &[u8]) -> BigUint {
    let mut b = Zeroizing::new(vec![1u8]);
    b.extend_from_slice(s);
    BigUint::from_be_bytes(&b)
}

/// The secret as `l` numbers, each with a 1 byte in front.
fn chunks(secret: &[u8], l: usize) -> Vec<BigUint> {
    let size = secret.len().div_ceil(l);
    (0..l)
        .map(|i| {
            let from = (i * size).min(secret.len());
            pad(&secret[from..(from + size).min(secret.len())])
        })
        .collect()
}

fn unchunk(v: &[BigUint]) -> Result<Zeroizing<Vec<u8>>> {
    let mut o = Zeroizing::new(Vec::new());
    for x in v {
        let b = Zeroizing::new(x.to_be_bytes());
        match b.split_first() {
            Some((1, s)) if s.len() <= SECRET_MAX => o.extend_from_slice(s),
            _ => return Err(Error::InvalidInput("the shares do not give a secret")),
        }
    }
    if !(1..=SECRET_MAX).contains(&o.len()) {
        return Err(Error::InvalidInput("the shares do not give a secret"));
    }
    Ok(o)
}

/// The numbers of each party's share.
fn deal(rng: &mut ChaCha20Rng, secret: &[u8], t: usize, n: usize) -> Result<Vec<Vec<BigUint>>> {
    let _ = rng;
    let all = ramp::split(&field(), &chunks(secret, t), n);
    Ok(all.into_iter().map(|s| vec![s.y]).collect())
}

/// `s`: index and numbers of at least `t` different parties, sorted by index.
fn join(s: &[(usize, Vec<BigUint>)], t: usize, n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let bad = || Error::InvalidInput("the shares do not fit together");
    let mut v = Vec::new();
    for (i, x) in s {
        let [y] = &x[..] else { return Err(bad()) };
        if *i > n {
            return Err(bad());
        }
        // the labels 1..=t belong to the polynomial itself
        v.push(Share0 {
            x: BigUint::from_u64((t + *i) as u64),
            y: y.clone(),
        });
    }
    let v = ramp::reconstruct(&field(), &v, t).ok_or_else(bad)?;
    unchunk(&v)
}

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
        nextssl_core::check_len("secret", secret.len(), 1, SECRET_MAX)?;
        if t < 2 {
            return Err(Error::InvalidInput("this scheme needs t >= 2"));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(&mut seed[..])?;
        let all = deal(&mut ChaCha20Rng::from_seed(&seed), secret, t, n)?;
        (1u8..)
            .zip(all)
            .map(|(i, v)| {
                let mut b = Zeroizing::new(vec![t as u8, n as u8, i]);
                for x in &v {
                    b.extend_from_slice(&x.to_be_bytes_padded(W));
                }
                Share::from_bytes(&b, SHARE)
            })
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        let first = shares
            .first()
            .ok_or(Error::InvalidInput("no shares"))?
            .as_bytes();
        let &[t, n, _, ..] = first else {
            return Err(Error::InvalidInput("a share is too short"));
        };
        let (t, n) = (usize::from(t), usize::from(n));
        nextssl_core::check_threshold(t, n, MAX_N)?;
        let mut all = Vec::with_capacity(shares.len());
        for s in shares {
            let s = s.as_bytes();
            let i = usize::from(*s.get(2).unwrap_or(&0));
            if s.len() != first.len() || s[..2] != first[..2] || i < 1 || i > n {
                return Err(Error::InvalidInput("the shares do not belong together"));
            }
            if (s.len() - 3) % W != 0 {
                return Err(Error::InvalidInput("malformed share"));
            }
            all.push((
                i,
                s[3..]
                    .chunks(W)
                    .map(BigUint::from_be_bytes)
                    .collect::<Vec<_>>(),
            ));
        }
        all.sort_by_key(|s| s.0);
        if all.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(Error::InvalidInput("duplicate share"));
        }
        if t < 2 || all.len() < t {
            return Err(Error::InvalidInput("too few shares"));
        }
        join(&all, t, n)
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
        for (t, n) in [(2, 3), (3, 5), (4, 4)] {
            for secret in [&b"s"[..], &[0u8; 64], &[0xFF; 64], b"\x00\x01secret"] {
                let all = Alg.split(secret, t, n, &mut Stream(9)).unwrap();
                assert_eq!(all.len(), n);
                for m in 1u32..1 << n {
                    let some: Vec<Share> = (0..n)
                        .filter(|i| m >> i & 1 == 1)
                        .map(|i| copy(&all[i]))
                        .collect();
                    match Alg.combine(&some) {
                        Ok(s) => assert!(some.len() >= t && s[..] == *secret),
                        Err(_) => assert!(some.len() < t, "{t} {n} {m:b}"),
                    }
                }
            }
        }
    }

    #[test]
    fn errors() {
        assert!(Alg.split(b"s", 1, 3, &mut Stream(1)).is_err());
        assert!(Alg.split(&[1; 65], 2, 3, &mut Stream(1)).is_err());
        assert!(Alg.split(b"", 2, 3, &mut Stream(1)).is_err());
        assert!(Alg.combine(&[]).is_err());
        let all = Alg.split(b"secret", 2, 3, &mut Stream(1)).unwrap();
        assert!(Alg.combine(&[copy(&all[0]), copy(&all[0])]).is_err());
    }
}
