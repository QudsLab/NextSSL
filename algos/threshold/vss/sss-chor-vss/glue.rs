//! Chor-Goldwasser-Micali-Awerbuch verifiable secret sharing (FOCS 1985) with public commitments, 2048-bit MODP group 14.
//! Adapter to secret-sharing-rs 0.6.0, module `cgma_vss`; no scheme step is implemented here. Secrets of 1 to 64 bytes
//! get a 1 byte in front (it keeps the length) and become numbers modulo 2^521 - 1. A share is t, n, the 1-based index
//! and the numbers of the scheme, 256 bytes each, big-endian. Every share carries the public commitments, and `combine`
//! checks each share against them. The randomness is the crate's ChaCha20 generator seeded with 32 bytes of the
//! caller's entropy source. Not constant time; t must be at least 2.

use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};
use secret_sharing::{
    cgma_vss::{self, DlogGroup},
    BigUint, ChaCha20Rng,
};

const MAX_N: usize = 32;
const SECRET_MAX: usize = 64;
/// Bytes of one number inside a share.
const W: usize = 256;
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

/// The 2048-bit MODP group of RFC 3526 (group 14): p = 2 q + 1; squares generate the subgroup of prime order q.
const P: [u8; 256] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D, 0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05,
    0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB,
    0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D, 0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04,
    0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2, 0xEC, 0x07, 0xA2, 0x8F,
    0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9, 0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18,
    0x39, 0x95, 0x49, 0x7C, 0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAC, 0xAA, 0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

fn group() -> Result<DlogGroup> {
    let p = BigUint::from_be_bytes(&P);
    // q = (p - 1) / 2 is p shifted right by one bit
    let mut q = P;
    for i in (0..256).rev() {
        q[i] = P[i] >> 1 | if i > 0 { P[i - 1] << 7 } else { 0 };
    }
    DlogGroup::new(p, BigUint::from_be_bytes(&q), BigUint::from_u64(4))
        .ok_or(Error::Backend("group parameters"))
}

/// The numbers of each party's share.
fn deal(rng: &mut ChaCha20Rng, secret: &[u8], t: usize, n: usize) -> Result<Vec<Vec<BigUint>>> {
    let (all, c) = cgma_vss::deal(&group()?, rng, &pad(secret), t, n);
    Ok(all
        .into_iter()
        .map(|s| [vec![s.value], c.c.clone()].concat())
        .collect())
}

/// `s`: index and numbers of at least `t` different parties, sorted by index.
fn join(s: &[(usize, Vec<BigUint>)], t: usize, n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let bad = || Error::InvalidInput("the shares do not fit together");
    let g = group()?;
    let mut v = Vec::new();
    for (i, x) in s {
        let (y, c) = x.split_first().ok_or_else(bad)?;
        // the commitments are public and the same for everybody
        if c.len() != t || n < t || c != &s[0].1[1..] {
            return Err(bad());
        }
        let share = cgma_vss::VssShare {
            player: *i,
            value: y.clone(),
        };
        if !cgma_vss::verify_share(&g, &cgma_vss::Commitments { c: c.to_vec() }, &share) {
            return Err(bad());
        }
        v.push(share);
    }
    let v = cgma_vss::reconstruct(&g, &v, t).ok_or_else(bad)?;
    unpad(&v)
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
        for (t, n) in [(2, 3)] {
            for secret in [&b"s"[..], &[0xFF; 64]] {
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
