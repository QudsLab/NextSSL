//! Rabin information dispersal (IDA). Adapter to secret-sharing-rs 0.6.0, module `ida`, over the prime 2^127 - 1. This
//! is an erasure code, NOT a secret sharing scheme: a single piece shows information about the data, only the size is
//! optimal. A share is t (1 byte) and the piece of the crate. 2 <= t <= n <= 255, up to 65536 bytes. Not constant time
//! in the shape of the shares.

use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};
use secret_sharing::{ida, mersenne127, PrimeField};

const MAX_N: usize = 255;
const DATA_MAX: usize = 1 << 16;
const SHARE: Len = Len::range(8, 1 << 17);

fn field() -> PrimeField {
    PrimeField::new(mersenne127())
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
        _rng: &mut dyn EntropySource,
    ) -> Result<Vec<Share>> {
        nextssl_core::check_threshold(t, n, MAX_N)?;
        nextssl_core::check_len("secret", secret.len(), 1, DATA_MAX)?;
        if t < 2 {
            return Err(Error::InvalidInput("the threshold must be at least 2"));
        }
        let all = ida::split(&field(), secret, t, n);
        all.iter()
            .map(|p| Share::from_bytes(&[&[t as u8][..], p].concat(), SHARE))
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        let t = *shares
            .first()
            .and_then(|s| s.as_bytes().first())
            .ok_or(Error::InvalidInput("no shares"))?;
        let mut pieces = Vec::new();
        for s in shares {
            SHARE.check("share", s.len())?;
            let s = s.as_bytes();
            // the length field is checked before the crate computes with it
            let size = u32::from_be_bytes([s[3], s[4], s[5], s[6]]) as usize;
            if s[0] != t || size == 0 || size > DATA_MAX {
                return Err(Error::InvalidInput("the shares do not belong together"));
            }
            pieces.push(&s[1..]);
        }
        let all = ida::reconstruct(&field(), &pieces, usize::from(t));
        all.map(Zeroizing::new).ok_or(Error::InvalidInput(
            "too few shares or shares that do not fit together",
        ))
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
            for secret in [&b"s"[..], &[0u8; 100], &[0xFF; 64]] {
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

    #[test]
    fn errors() {
        assert!(Alg.split(b"s", 1, 3, &mut Stream(1)).is_err());
        assert!(Alg.split(b"", 2, 3, &mut Stream(1)).is_err());
        let all = Alg.split(b"secret", 2, 3, &mut Stream(1)).unwrap();
        assert!(Alg.combine(&[copy(&all[0]), copy(&all[0])]).is_err());
    }
}
