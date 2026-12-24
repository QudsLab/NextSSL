//! Adapter: FF3-1 format-preserving encryption with AES (56-bit tweak) -> nextssl `BlockMode`. Composition of existing primitives; format in algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(16, 32);
const NONCE: Len = Len::fixed(7);
const DATA: Len = Len::range(2, 192);

use aes::cipher::{BlockCipherEncrypt, KeyInit};

type Aes = Box<dyn Fn(&mut [u8; 16])>;

fn aes(key: &[u8]) -> Result<Aes> {
    fn f<C: KeyInit + BlockCipherEncrypt<BlockSize = aes::cipher::consts::U16> + 'static>(
        key: &[u8],
    ) -> Result<Aes> {
        let c = C::new_from_slice(key).map_err(|_| Error::Backend("AES key"))?;
        Ok(Box::new(move |b| {
            let mut x = (*b).into();
            c.encrypt_block(&mut x);
            *b = x.into();
        }))
    }
    match key.len() {
        16 => f::<aes::Aes128>(key),
        24 => f::<aes::Aes192>(key),
        32 => f::<aes::Aes256>(key),
        n => Err(Error::InvalidLength {
            what: "key",
            got: n,
            min: 16,
            max: 32,
        }),
    }
}

/// Digits, least significant first, to a number.
fn num<'a>(d: impl DoubleEndedIterator<Item = &'a u8>, radix: u64) -> u128 {
    d.rev()
        .fold(0, |v, x| v * u128::from(radix) + u128::from(*x))
}

/// Number to digits, least significant first.
fn digits<'a>(mut v: u128, radix: u64, out: impl Iterator<Item = &'a mut u8>) {
    let r = u128::from(radix);
    for o in out {
        *o = (v % r) as u8;
        v /= r;
    }
}

/// a + b or a - b modulo m, for a < m.
fn addmod(enc: bool, a: u128, b: u128, m: u128) -> u128 {
    let b = b % m;
    if enc {
        (a + b) % m
    } else {
        (a + m - b) % m
    }
}

fn check_digits(d: &[u8], radix: u64) -> Result<()> {
    if d.iter().any(|x| u64::from(*x) >= radix) {
        return Err(Error::InvalidInput(
            "every data byte must be a digit below the radix",
        ));
    }
    Ok(())
}

/// P = W ^ i || NUM(REV(B)) in 12 bytes; S = REVB(AES_REVB(K)(REVB(P))); the halves hold the low digit first.
fn crypt(enc: bool, radix: u64, key: &[u8], tweak: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    check_digits(data, radix)?;
    let n = data.len();
    let r = u128::from(radix);
    let big = |n: usize| (0..n).try_fold(1u128, |v, _| v.checked_mul(r));
    let u = n.div_ceil(2);
    // radix^u <= 2^96 and radix^n >= 1000000
    if big(u).map_or(true, |x| x > 1 << 96) || big(n).is_some_and(|x| x < 1000000) {
        return Err(Error::InvalidInput(
            "the data length is outside the range allowed for this radix",
        ));
    }
    let mut rk = Zeroizing::new(key.to_vec());
    rk.reverse();
    let c = aes(&rk)?;
    let left = [tweak[0], tweak[1], tweak[2], tweak[3] & 0xf0];
    let right = [tweak[4], tweak[5], tweak[6], tweak[3] << 4];
    let m = [r.pow(u as u32), r.pow((n - u) as u32)];
    // half[0] is changed in even rounds, half[1] in odd rounds
    let mut half = [num(data[..u].iter(), radix), num(data[u..].iter(), radix)];
    for j in 0..8 {
        let i = if enc { j } else { 7 - j };
        let h = i % 2;
        let w = if h == 0 { right } else { left };
        let mut p = [0u8; 16];
        p.copy_from_slice(&half[1 - h].to_be_bytes());
        p[..4].copy_from_slice(&w);
        p[3] ^= i as u8;
        p.reverse();
        c(&mut p);
        half[h] = addmod(enc, half[h], u128::from_le_bytes(p), m[h]);
    }
    let mut out = vec![0u8; n];
    let (a, b) = out.split_at_mut(u);
    digits(half[0], radix, a.iter_mut());
    digits(half[1], radix, b.iter_mut());
    Ok(out)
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

/// Registry constructor. Parameter `radix` (2..=256, default 10).
pub fn new(params: &Params) -> Result<Box<dyn BlockMode>> {
    let p = params.opt_u64("radix")?.unwrap_or(10);
    if !(2..=256).contains(&p) {
        return Err(Error::ParamOutOfRange("radix"));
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
                p: v["params"]["radix"].as_u64().unwrap(),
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
        let k = SymmetricKey::from_bytes(&[7; 16], KEY).unwrap();
        assert!(c.encrypt(&k, &[0; 7], &[255; 8]).is_err());
        assert!(c.encrypt(&k, &[0; 8], &[1; 8]).is_err());
        assert!(c.encrypt(&k, &[0; 7], &[]).is_err());
    }
}
