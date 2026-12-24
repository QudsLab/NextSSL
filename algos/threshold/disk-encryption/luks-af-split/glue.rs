//! LUKS anti-forensic splitter. Follows lib/luks1/af.c of cryptsetup 2.7.5. Line-by-line port of AF_split, AF_merge and
//! diffuse. The secret is blown up to n stripes and every one of them is needed (t = n, 2 to 4000; LUKS uses 4000), so
//! that it is enough to destroy one of them. A share is the number of the stripe (2 bytes, big-endian, from 0) and the
//! stripe. No check of the stripes.

use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};
use sha2::Digest;

const MAX_N: usize = 4000;
const SECRET_MAX: usize = 1024;
const SHARE: Len = Len::range(3, 2 + SECRET_MAX);

type Hash = fn(&[u8]) -> Vec<u8>;

/// Spreads each chunk of the size of the hash: `H(number || chunk)`.
fn diffuse(hash: Hash, size: usize, buf: &mut [u8]) {
    for (i, c) in buf.chunks_mut(size).enumerate() {
        let h = Zeroizing::new(hash(&Zeroizing::new(
            [&(i as u32).to_be_bytes()[..], c].concat(),
        )));
        c.copy_from_slice(&h[..c.len()]);
    }
}

fn xor(a: &mut [u8], b: &[u8]) {
    a.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
}

struct Alg {
    hash: Hash,
    size: usize,
}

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
        if t != n || !(2..=MAX_N).contains(&n) {
            return Err(Error::InvalidInput(
                "all of 2 to 4000 stripes are needed: t = n",
            ));
        }
        nextssl_core::check_len("secret", secret.len(), 1, SECRET_MAX)?;
        let mut buf = Zeroizing::new(vec![0u8; secret.len()]);
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let mut s = Zeroizing::new(vec![0u8; 2 + secret.len()]);
            s[..2].copy_from_slice(&(i as u16).to_be_bytes());
            if i + 1 < n {
                rng.fill(&mut s[2..])?;
                xor(&mut buf, &s[2..]);
                diffuse(self.hash, self.size, &mut buf);
            } else {
                xor(&mut s[2..], secret);
                xor(&mut s[2..], &buf);
            }
            out.push(Share::from_bytes(&s, SHARE)?);
        }
        Ok(out)
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        if !(2..=MAX_N).contains(&shares.len()) {
            return Err(Error::InvalidInput("too few or too many stripes"));
        }
        let mut sorted: Vec<&[u8]> = shares.iter().map(Share::as_bytes).collect();
        sorted.sort();
        for (i, s) in sorted.iter().enumerate() {
            SHARE.check("share", s.len())?;
            if s.len() != sorted[0].len() || s[..2] != (i as u16).to_be_bytes() {
                return Err(Error::InvalidInput(
                    "a stripe is missing, repeated or has another size",
                ));
            }
        }
        let mut buf = Zeroizing::new(vec![0u8; sorted[0].len() - 2]);
        for (i, s) in sorted.iter().enumerate() {
            xor(&mut buf, &s[2..]);
            if i + 1 < sorted.len() {
                diffuse(self.hash, self.size, &mut buf);
            }
        }
        Ok(buf)
    }
}

/// Registry constructor. `hash`: `sha1`, `sha256` (default) or `sha512`.
pub fn new(params: &Params) -> Result<Box<dyn Threshold>> {
    let (hash, size): (Hash, usize) = match params.opt_str("hash")?.unwrap_or("sha256") {
        "sha1" => (|b| sha1::Sha1::digest(b).to_vec(), 20),
        "sha256" => (|b| sha2::Sha256::digest(b).to_vec(), 32),
        "sha512" => (|b| sha2::Sha512::digest(b).to_vec(), 64),
        _ => return Err(Error::InvalidInput("hash must be sha1, sha256 or sha512")),
    };
    Ok(Box::new(Alg { hash, size }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    struct Stream(Vec<u8>);
    impl EntropySource for Stream {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            let rest = self.0.split_off(out.len());
            out.copy_from_slice(&self.0);
            self.0 = rest;
            Ok(())
        }
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let hash = v["params"]["hash"].as_str().unwrap();
            let a =
                new(&Params::new().with("hash", nextssl_core::Value::Str(hash.into()))).unwrap();
            let secret = unhex(&v["secret_hex"]);
            let want: Vec<Vec<u8>> = v["stripes_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(unhex)
                .collect();
            let n = want.len();
            let mut all = a
                .split(&secret, n, n, &mut Stream(want[..n - 1].concat()))
                .unwrap();
            assert!(
                all.iter()
                    .zip(&want)
                    .all(|(a, b)| a.as_bytes()[2..] == b[..]),
                "{}",
                v["id"]
            );
            assert_eq!(a.combine(&all).unwrap()[..], secret);
            all.reverse();
            assert_eq!(a.combine(&all).unwrap()[..], secret);
            assert!(a.combine(&all[1..]).map_or(true, |s| s[..] != secret));
            assert!(a.combine(&all[..n - 1]).is_err());
            assert!(a.split(&secret, 2, 3, &mut Stream(vec![0; 999])).is_err());
        }
    }
}
