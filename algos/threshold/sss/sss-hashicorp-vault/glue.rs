//! Shamir secret sharing in the share format of HashiCorp Vault. Line-by-line port of shamir/shamir.go (v1.13.0) over
//! GF(2^8): a share is the values of all bytes followed by its x coordinate, which is random. The format does not store
//! the threshold and has no check, so too few shares (but at least two) give a wrong secret without an error, as
//! upstream. 2 <= t <= n <= 255, secrets up to 65536 bytes. The x coordinates come from a Fisher-Yates shuffle with
//! rejection sampling (upstream: Go `math/rand`). Not constant time in the shape of the shares.

use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};

const MAX_N: usize = 255;
const SECRET_MAX: usize = 1 << 16;
const SHARE: Len = Len::range(2, SECRET_MAX + 1);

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

/// A uniform number below `n <= 255`.
fn below(n: usize, rng: &mut dyn EntropySource) -> Result<usize> {
    let mut b = [0u8];
    loop {
        rng.fill(&mut b)?;
        if usize::from(b[0]) < 256 - 256 % n {
            return Ok(usize::from(b[0]) % n);
        }
    }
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
            return Err(Error::InvalidInput("the threshold must be at least 2"));
        }
        let mut xs: Vec<u8> = (1..=255).collect();
        for i in 0..n {
            let j = i + below(255 - i, rng)?;
            xs.swap(i, j);
        }
        let mut c = Zeroizing::new(vec![0u8; secret.len() * (t - 1)]);
        rng.fill(&mut c)?;
        xs[..n]
            .iter()
            .map(|&x| {
                let mut b = Zeroizing::new(Vec::with_capacity(secret.len() + 1));
                for (s, c) in secret.iter().zip(c.chunks(t - 1)) {
                    b.push(c.iter().rev().fold(0, |y, c| mul(y ^ c, x)) ^ s);
                }
                b.push(x);
                Share::from_bytes(&b, SHARE)
            })
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        if shares.len() < 2 {
            return Err(Error::InvalidInput("less than two shares"));
        }
        let (mut xs, mut ys) = (Vec::new(), Vec::new());
        for s in shares {
            SHARE.check("share", s.len())?;
            let Some((&x, y)) = s.as_bytes().split_last() else {
                return Err(Error::InvalidInput("empty share"));
            };
            if s.len() != shares[0].len() || x == 0 || xs.contains(&x) {
                return Err(Error::InvalidInput(
                    "shares of different lengths, a zero or a repeated coordinate",
                ));
            }
            xs.push(x);
            ys.push(y);
        }
        Ok(interpolate(&xs, &ys, 0))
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
            for secret in [&b"sixteen byte key"[..], &[0u8; 40]] {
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
                        Err(_) => assert!(some.len() < 2, "{t} {n} {m:b}"),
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

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let shares = v["shares_hex"].as_array().unwrap();
            let s: Vec<Share> = shares
                .iter()
                .map(|s| Share::from_bytes(&unhex(s), SHARE).unwrap())
                .collect();
            assert_eq!(Alg.combine(&s).unwrap()[..], unhex(&v["secret_hex"]));
        }
    }

    #[test]
    fn errors() {
        assert!(Alg.split(b"s", 1, 3, &mut Stream(1)).is_err());
        assert!(Alg.split(b"", 2, 3, &mut Stream(1)).is_err());
        let all = Alg.split(b"secret", 2, 255, &mut Stream(1)).unwrap();
        assert!(Alg.combine(&[copy(&all[0]), copy(&all[0])]).is_err());
        assert_eq!(Alg.combine(&all).unwrap()[..], *b"secret");
    }
}
