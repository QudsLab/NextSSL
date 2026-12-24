//! Franklin-Yung packed secret sharing. Port of src/packed.rs of rust-threshold-secret-sharing (the `PSS_4_26_3` set:
//! three secrets per polynomial, 26 shares, any 4 say nothing, 7 rebuild; prime 433). The transforms are computed
//! directly instead of with the FFT: same values. The secret is a list of bytes, padded with zeros to a multiple of
//! three; its length is in the shares. A share is the length (2 bytes, big-endian), the 0-based index and one number (2
//! bytes, big-endian) per three bytes. Up to 3072 bytes. The random numbers cover 0..=432 uniformly (upstream leaves
//! out 432). Not constant time in the shape of the shares.

use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};

const PRIME: i64 = 433;
const OMEGA_SECRETS: i64 = 354;
const OMEGA_SHARES: i64 = 17;
/// Random numbers per polynomial.
const THRESHOLD: usize = 4;
const SECRETS: usize = 3;
const LIMIT: usize = THRESHOLD + SECRETS;
const SHARES: usize = 26;
const SECRET_MAX: usize = 3072;
const SHARE: Len = Len::range(5, 3 + 2 * SECRET_MAX / SECRETS);

fn mod_pow(mut x: i64, mut e: usize) -> i64 {
    let mut acc = 1;
    while e > 0 {
        if e % 2 == 1 {
            acc = acc * x % PRIME;
        }
        x = x * x % PRIME;
        e >>= 1;
    }
    acc
}

fn inverse(x: i64) -> i64 {
    mod_pow(x, PRIME as usize - 2)
}

/// `a(omega^i)`, the forward transform.
fn evaluate(a: &[i64], x: i64) -> i64 {
    a.iter().rev().fold(0, |r, c| (r * x + c) % PRIME)
}

/// The coefficients of the polynomial with the value 0 at 1, the secrets and the random numbers at the next powers.
fn recover_polynomial(secrets: &[i64], random: &[i64]) -> Zeroizing<Vec<i64>> {
    let mut values = Zeroizing::new(vec![0]);
    values.extend(secrets);
    values.extend(random);
    let w = inverse(OMEGA_SECRETS);
    let n = inverse(values.len() as i64);
    Zeroizing::new(
        (0..values.len())
            .map(|i| evaluate(&values, mod_pow(w, i)) * n % PRIME)
            .collect(),
    )
}

/// The secrets of the points `(index, value)`.
fn reconstruct(points: &[(usize, i64)]) -> [i64; SECRETS] {
    let mut p: Vec<(i64, i64)> = points
        .iter()
        .map(|&(i, y)| (mod_pow(OMEGA_SHARES, i + 1), y))
        .collect();
    // the missing value at 1 is zero
    p.push((1, 0));
    std::array::from_fn(|e| {
        let x = mod_pow(OMEGA_SECRETS, e + 1);
        let mut sum = 0;
        for (i, &(xi, yi)) in p.iter().enumerate() {
            let (mut n, mut d) = (yi, 1);
            for (j, &(xj, _)) in p.iter().enumerate() {
                if i != j {
                    n = n * (x - xj + PRIME) % PRIME;
                    d = d * (xi - xj + PRIME) % PRIME;
                }
            }
            sum = (sum + n * inverse(d)) % PRIME;
        }
        sum
    })
}

struct Alg;

impl Threshold for Alg {
    fn max_parties(&self) -> usize {
        SHARES
    }

    fn split(
        &self,
        secret: &[u8],
        t: usize,
        n: usize,
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<Share>> {
        if (t, n) != (LIMIT, SHARES) {
            return Err(Error::InvalidInput("the parameter set is 7 of 26"));
        }
        nextssl_core::check_len("secret", secret.len(), 1, SECRET_MAX)?;
        let size = (secret.len() as u16).to_be_bytes();
        let mut out: Vec<_> = (0..n)
            .map(|i| Zeroizing::new(vec![size[0], size[1], i as u8]))
            .collect();
        for block in secret.chunks(SECRETS) {
            let mut s = Zeroizing::new([0i64; SECRETS]);
            s.iter_mut()
                .zip(block)
                .for_each(|(a, b)| *a = i64::from(*b));
            let mut r = Zeroizing::new([0i64; THRESHOLD]);
            for r in r.iter_mut() {
                *r = loop {
                    let mut b = Zeroizing::new([0u8; 2]);
                    rng.fill(&mut b[..])?;
                    let v = i64::from(u16::from_be_bytes(*b) & 511);
                    if v < PRIME {
                        break v;
                    }
                };
            }
            let poly = recover_polynomial(&s[..], &r[..]);
            for (i, o) in out.iter_mut().enumerate() {
                let y = evaluate(&poly, mod_pow(OMEGA_SHARES, i + 1)) as u16;
                o.extend_from_slice(&y.to_be_bytes());
            }
        }
        out.iter().map(|o| Share::from_bytes(o, SHARE)).collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        let bad = || Error::InvalidInput("the shares do not fit together");
        if shares.len() < LIMIT {
            return Err(Error::InvalidInput("too few shares"));
        }
        let first = shares[0].as_bytes();
        let size = usize::from(u16::from_be_bytes([first[0], first[1]]));
        let mut seen = [false; SHARES];
        for s in shares {
            SHARE.check("share", s.len())?;
            let b = s.as_bytes();
            let i = usize::from(b[2]);
            let fits = b.len() == 3 + 2 * size.div_ceil(SECRETS) && b[..2] == first[..2];
            if !fits || i >= SHARES || std::mem::replace(&mut seen[i], true) {
                return Err(bad());
            }
        }
        let mut out = Zeroizing::new(Vec::with_capacity(size + 2));
        for k in 0..size.div_ceil(SECRETS) {
            let mut points = Zeroizing::new(Vec::new());
            for s in shares {
                let b = s.as_bytes();
                let y = i64::from(u16::from_be_bytes([b[3 + 2 * k], b[4 + 2 * k]]));
                if y >= PRIME {
                    return Err(bad());
                }
                points.push((usize::from(b[2]), y));
            }
            for v in reconstruct(&points) {
                out.push(u8::try_from(v).map_err(|_| bad())?);
            }
        }
        if out[size..].iter().any(|b| *b != 0) {
            return Err(bad());
        }
        out.truncate(size);
        Ok(out)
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

    /// The values of the unit tests of the source (`test_recover_polynomial`, `test_evaluate_polynomial`).
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let v = &j["vectors"][0];
        let l = |n: &str| -> Vec<i64> {
            v[n].as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_i64().unwrap())
                .collect()
        };
        let p = recover_polynomial(&l("secrets"), &l("randomness"));
        let positive =
            |a: Vec<i64>| -> Vec<i64> { a.iter().map(|x| x.rem_euclid(PRIME)).collect() };
        assert_eq!(p[..], positive(l("polynomial")));
        let points: Vec<i64> = (0..27)
            .map(|i| evaluate(&l("coefficients"), mod_pow(OMEGA_SHARES, i)))
            .collect();
        assert_eq!(points, l("points"));
    }

    #[test]
    fn subsets() {
        for size in [1, 2, 3, 100, SECRET_MAX] {
            let secret: Vec<u8> = (0..size).map(|i| (i * 7 + 250) as u8).collect();
            let all = Alg.split(&secret, 7, 26, &mut Stream(5)).unwrap();
            for start in 0..19 {
                let some: Vec<Share> = (0..7).map(|i| copy(&all[(start + i * 3) % 26])).collect();
                assert_eq!(Alg.combine(&some).unwrap()[..], secret);
                assert!(Alg.combine(&some[1..]).is_err());
            }
            assert_eq!(Alg.combine(&all).unwrap()[..], secret);
        }
        assert!(Alg.split(b"s", 2, 3, &mut Stream(1)).is_err());
        assert!(Alg.split(b"", 7, 26, &mut Stream(1)).is_err());
    }
}
