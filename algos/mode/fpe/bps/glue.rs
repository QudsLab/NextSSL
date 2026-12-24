//! Adapter: BPS format-preserving encryption (Brier, Peyrin, Stern) with AES, 8 rounds -> nextssl `BlockMode`. Composition of existing primitives; format in algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::range(16, 32);
const NONCE: Len = Len::fixed(8);
const DATA: Len = Len::range(2, 1048576);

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

/// Internal cipher BC (algorithms 1 and 2): 8 rounds, digits low first, the AES block is the 128-bit number (T ^ i) * 2^96 + half.
fn bc(c: &Aes, enc: bool, radix: u64, t: [u32; 2], d: &mut [u8]) {
    let l = d.len().div_ceil(2);
    let r = u128::from(radix);
    let (a, b) = d.split_at_mut(l);
    let m = [r.pow(a.len() as u32), r.pow(b.len() as u32)];
    let mut half = [num(a.iter(), radix), num(b.iter(), radix)];
    for j in 0..8u32 {
        let i = if enc { j } else { 7 - j };
        let h = (i % 2) as usize;
        let mut p = (u128::from(t[1 - h] ^ i) << 96 | half[1 - h]).to_be_bytes();
        c(&mut p);
        half[h] = addmod(enc, half[h], u128::from_be_bytes(p), m[h]);
    }
    digits(half[0], radix, a.iter_mut());
    digits(half[1], radix, b.iter_mut());
}

/// Operating mode (algorithms 3 and 4). Tweak: 8 bytes, T_L || T_R, big-endian.
fn crypt(enc: bool, radix: u64, key: &[u8], tweak: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    check_digits(data, radix)?;
    let c = aes(key)?;
    let word = |i: usize| u32::from_be_bytes([tweak[i], tweak[i + 1], tweak[i + 2], tweak[i + 3]]);
    let t = |i: usize| [word(0) ^ (i as u32) << 16, word(4) ^ (i as u32) << 16];
    let mut y = data.to_vec();
    let n = y.len();
    let r = u128::from(radix);
    // max_b = 2 * floor(log_radix(2^96))
    let mut half = 0;
    let mut v = r;
    while v <= 1 << 96 {
        half += 1;
        v *= r;
    }
    let max = 2 * half;
    if n <= max {
        bc(&c, enc, radix, t(0), &mut y);
        return Ok(y);
    }
    // whole blocks 0..k, then `rest` (1..=max) digits
    let k = (n - 1) / max;
    let rest = n - k * max;
    let mix = |y: &mut [u8], at: usize, len: usize| {
        for i in at..at + len {
            let p = u64::from(y[i - max]);
            let x = u64::from(y[i]);
            y[i] = ((if enc { x + p } else { x + radix - p }) % radix) as u8;
        }
    };
    if enc {
        for i in 0..k {
            if i > 0 {
                mix(&mut y, i * max, max);
            }
            bc(&c, true, radix, t(i), &mut y[i * max..(i + 1) * max]);
        }
        mix(&mut y, n - rest, rest);
        bc(&c, true, radix, t(k), &mut y[n - max..]);
    } else {
        bc(&c, false, radix, t(k), &mut y[n - max..]);
        mix(&mut y, n - rest, rest);
        for i in (0..k).rev() {
            bc(&c, false, radix, t(i), &mut y[i * max..(i + 1) * max]);
            if i > 0 {
                mix(&mut y, i * max, max);
            }
        }
    }
    Ok(y)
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
        assert!(c.encrypt(&k, &[0; 8], &[255; 8]).is_err());
        assert!(c.encrypt(&k, &[0; 9], &[1; 8]).is_err());
        assert!(c.encrypt(&k, &[0; 8], &[]).is_err());
    }
}
