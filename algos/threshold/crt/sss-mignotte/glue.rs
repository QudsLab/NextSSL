//! Mignotte secret sharing by the Chinese remainder theorem (1982). Adapter to secret-sharing-rs 0.6.0, module
//! `mignotte`; no scheme step is implemented here. Secrets of 1 to 64 bytes get a 1 byte in front (it keeps the length)
//! and become numbers modulo 2^521 - 1. A share is t, n, the 1-based index and the numbers of the scheme, 67 bytes
//! each, big-endian. The scheme uses no randomness: single shares give partial information, so it is not perfect. The
//! randomness is the crate's ChaCha20 generator seeded with 32 bytes of the caller's entropy source. Not constant time;
//! t must be at least 2.

use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};
use secret_sharing::{
    mignotte::{self, MignotteSequence},
    BigUint, ChaCha20Rng,
};

const MAX_N: usize = 16;
const SECRET_MAX: usize = 64;
/// Bytes of one number inside a share.
const W: usize = 67;
const SHARE: Len = Len::range(3, 1 << 20);

fn pad(s: &[u8]) -> BigUint {
    let mut b = Zeroizing::new(vec![1u8]);
    b.extend_from_slice(s);
    BigUint::from_be_bytes(&b)
}

fn unpad(v: &BigUint) -> Result<Zeroizing<Vec<u8>>> {
    let b = Zeroizing::new(v.to_be_bytes());
    match b.split_first() {
        Some((1, s)) if (1..=SECRET_MAX).contains(&s.len()) => Ok(Zeroizing::new(s.to_vec())),
        _ => Err(Error::InvalidInput("the shares do not give a secret")),
    }
}

/// The public moduli: 2^528 plus these numbers are the first 16 primes above 2^528.
const OFFSETS: [u16; 16] = [
    381, 555, 771, 1153, 1311, 1557, 2415, 2523, 2817, 3193, 3645, 4077, 4711, 5397, 5775, 6121,
];

fn moduli(n: usize) -> Vec<BigUint> {
    let mut b = [0u8; 67];
    b[0] = 1;
    OFFSETS[..n]
        .iter()
        .map(|o| {
            b[65..].copy_from_slice(&o.to_be_bytes());
            BigUint::from_be_bytes(&b)
        })
        .collect()
}

/// The numbers of each party's share.
fn deal(rng: &mut ChaCha20Rng, secret: &[u8], t: usize, n: usize) -> Result<Vec<Vec<BigUint>>> {
    let p = MignotteSequence::new(moduli(n), t)
        .ok_or(Error::InvalidInput("no parameters for this t and n"))?;
    let _ = rng;
    // the scheme shares numbers above alpha: the secret is moved there
    let s = pad(secret).add_ref(&p.alpha().add_ref(&BigUint::from_u64(1)));
    let all = mignotte::split(&p, &s);
    Ok(all.into_iter().map(|s| vec![s.residue]).collect())
}

/// `s`: index and numbers of at least `t` different parties, sorted by index.
fn join(s: &[(usize, Vec<BigUint>)], t: usize, n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let bad = || Error::InvalidInput("the shares do not fit together");
    let p = MignotteSequence::new(moduli(n), t).ok_or_else(bad)?;
    let mut v = Vec::new();
    for (i, x) in s {
        let [y] = &x[..] else { return Err(bad()) };
        v.push(mignotte::Share {
            index: *i,
            residue: y.clone(),
        });
    }
    let base = p.alpha().add_ref(&BigUint::from_u64(1));
    let v = mignotte::reconstruct(&p, &v).ok_or_else(bad)?;
    if v <= base {
        return Err(bad());
    }
    unpad(&v.sub_ref(&base))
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
