//! Krawczyk computational secret sharing (SSMS). The secret is encrypted with AES-128-CTR (zero nonce) under a fresh
//! key; the ciphertext is dispersed with the information dispersal of Rabin, the key shared with the scheme of Shamir,
//! both by secret-sharing-rs 0.6.0 over the prime 2^127 - 1. A share is t (1 byte), the key share (38 bytes) and the
//! ciphertext piece. The basic scheme of the paper: no protection against wrong shares beyond the checks of the crate.
//! 2 <= t <= n <= 255, up to 65536 bytes. Not constant time in the shape of the shares.

use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};
use secret_sharing::{bytes, ida, mersenne127, ChaCha20Rng, PrimeField};

const MAX_N: usize = 255;
const DATA_MAX: usize = 1 << 16;
/// Bytes of a key share: 6 of header and two field elements.
const KEY: usize = 38;
const SHARE: Len = Len::range(1 + KEY + 7, 1 << 17);

fn field() -> PrimeField {
    PrimeField::new(mersenne127())
}

/// Encrypts or decrypts in place.
fn crypt(key: &[u8], data: &mut [u8]) -> Result<()> {
    use ctr::cipher::{KeyIvInit, StreamCipher};
    let iv = [0u8; 16];
    let c = ctr::Ctr128BE::<aes::Aes128>::new_from_slices(key, &iv);
    c.map_err(|_| Error::Backend("aes key"))?
        .apply_keystream(data);
    Ok(())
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
        nextssl_core::check_len("secret", secret.len(), 1, DATA_MAX)?;
        if t < 2 {
            return Err(Error::InvalidInput("the threshold must be at least 2"));
        }
        let mut key = Zeroizing::new([0u8; 16]);
        rng.fill(&mut key[..])?;
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(&mut seed[..])?;
        let mut data = secret.to_vec();
        crypt(&key[..], &mut data)?;
        let keys = bytes::split(&field(), &mut ChaCha20Rng::from_seed(&seed), &key[..], t, n);
        let pieces = ida::split(&field(), &data, t, n);
        keys.into_iter()
            .map(Zeroizing::new)
            .zip(&pieces)
            .map(|(k, p)| {
                Share::from_bytes(&Zeroizing::new([&[t as u8][..], &k, p].concat()), SHARE)
            })
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        let bad = || Error::InvalidInput("too few shares or shares that do not fit together");
        let t = *shares
            .first()
            .and_then(|s| s.as_bytes().first())
            .ok_or(Error::InvalidInput("no shares"))?;
        let (mut keys, mut pieces) = (Vec::new(), Vec::new());
        for s in shares {
            SHARE.check("share", s.len())?;
            let (k, p) = s.as_bytes()[1..].split_at(KEY);
            let size = |b: &[u8]| u32::from_be_bytes([b[2], b[3], b[4], b[5]]) as usize;
            if s.as_bytes()[0] != t
                || size(k) != 16
                || !(1..=DATA_MAX).contains(&size(p))
                || k[1] != p[1]
            {
                return Err(bad());
            }
            keys.push(k);
            pieces.push(p);
        }
        let key =
            Zeroizing::new(bytes::reconstruct(&field(), &keys, usize::from(t)).ok_or_else(bad)?);
        let data = ida::reconstruct(&field(), &pieces, usize::from(t)).ok_or_else(bad)?;
        let mut data = Zeroizing::new(data);
        crypt(&key, &mut data)?;
        Ok(data)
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
