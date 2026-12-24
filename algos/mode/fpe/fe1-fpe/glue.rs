//! Adapter: FE1 format-preserving encryption (Bellare, Ristenpart, Rogaway, Stegers), Botan format with HMAC-SHA-256 and 3 rounds -> nextssl `BlockMode`. Composition of existing primitives; format in algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(1, 1024);
const NONCE: Len = Len::range(0, 1024);
const DATA: Len = Len::fixed(8);

use hmac::{Hmac, KeyInit, Mac};

fn mac(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32]> {
    let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key)
        .map_err(|_| Error::Backend("hmac key"))?;
    for p in parts {
        m.update(p);
    }
    Ok(m.finalize().into_bytes().into())
}

/// Splits the modulus into two factors as `factor()` of fpe_fe1.cpp does (trial division by the primes below 65521);
/// the larger one comes first (compat mode).
fn factor(mut n: u64) -> Option<(u64, u64)> {
    let z = n.trailing_zeros();
    let (mut a, mut b) = (1u64 << (z / 2), 1u64 << (z - z / 2));
    n >>= z;
    let mut p = 3;
    while p <= 65521 && n > 1 {
        while n % p == 0 {
            a *= p;
            if a > b {
                (a, b) = (b, a);
            }
            n /= p;
        }
        p += 2;
    }
    if a > b {
        (a, b) = (b, a);
    }
    a *= n;
    (a > 1 && b > 1).then_some((a.max(b), a.min(b)))
}

/// Minimal big-endian bytes; zero has none.
fn bytes(v: u64) -> Vec<u8> {
    v.to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect()
}

/// Data: the number, 8 bytes big-endian, below the modulus.
fn crypt(enc: bool, n: u64, key: &[u8], tweak: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut x = data.iter().fold(0u64, |v, b| v << 8 | u64::from(*b));
    if x >= n {
        return Err(Error::InvalidInput("the number must be below the modulus"));
    }
    let (a, b) = factor(n).ok_or(Error::ParamOutOfRange("modulus"))?;
    let nb = bytes(n);
    let t = mac(
        key,
        &[
            &(nb.len() as u32).to_be_bytes(),
            &nb,
            &(tweak.len() as u32).to_be_bytes(),
            tweak,
        ],
    )?;
    // F(round, r) mod a
    let f = |i: u32, r: u64| -> Result<u64> {
        let rb = bytes(r);
        let h = mac(
            key,
            &[&t, &i.to_be_bytes(), &(rb.len() as u32).to_be_bytes(), &rb],
        )?;
        Ok(h.iter()
            .fold(0u128, |v, b| (v << 8 | u128::from(*b)) % u128::from(a)) as u64)
    };
    for j in 0..3 {
        if enc {
            let (l, r) = (x / b, x % b);
            x = a * r + (l + f(j, r)?) % a;
        } else {
            let (r, w) = (x / a, x % a);
            x = b * ((w + a - f(2 - j, r)?) % a) + r;
        }
    }
    Ok(x.to_be_bytes().to_vec())
}

struct Impl {
    p: u64,
}

impl Impl {
    fn go(&self, enc: bool, key: &SymmetricKey, nonce: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        DATA.check("data", data.len())?;
        crypt(enc, self.p, key.as_bytes(), nonce, data)
    }
}

impl BlockMode for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            block: Some(Len::fixed(1)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.go(true, key, nonce, pt)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.go(false, key, nonce, ct).map(Zeroizing::new)
    }
}

/// Registry constructor. Parameter `modulus` (4..=9223372036854775807, default 1000000).
pub fn new(params: &Params) -> Result<Box<dyn BlockMode>> {
    let p = params.opt_u64("modulus")?.unwrap_or(1000000);
    if !(4..=9223372036854775807).contains(&p) {
        return Err(Error::ParamOutOfRange("modulus"));
    }
    if factor(p).is_none() {
        return Err(Error::ParamOutOfRange("modulus"));
    }
    Ok(Box::new(Impl { p }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in doc["vectors"].as_array().unwrap() {
            let c = Impl {
                p: v["params"]["modulus"].as_u64().unwrap(),
            };
            let f = |n: &str| unhex(v[n].as_str().unwrap());
            let k = SymmetricKey::from_bytes(&f("key_hex"), KEY).unwrap();
            assert_eq!(
                c.encrypt(&k, &f("nonce_hex"), &f("pt_hex")).unwrap(),
                f("ct_hex"),
                "{}",
                v["id"]
            );
            assert_eq!(
                *c.decrypt(&k, &f("nonce_hex"), &f("ct_hex")).unwrap(),
                f("pt_hex"),
                "{}",
                v["id"]
            );
        }
    }

    #[test]
    fn refuses_bad_input() {
        let c = new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[7; 1], KEY).unwrap();
        assert!(c.encrypt(&k, &[0; 0], &[255; 8]).is_err());
        assert!(c.encrypt(&k, &[0; 1025], &[1; 8]).is_err());
        assert!(c.encrypt(&k, &[0; 0], &[]).is_err());
    }
}
