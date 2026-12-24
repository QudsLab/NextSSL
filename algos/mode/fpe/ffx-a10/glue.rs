//! Adapter: FFX-A10 format-preserving encryption (4 to 36 decimal digits, AES-128) -> nextssl `BlockMode`. Composition of existing primitives; format in algo.toml.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(16);
const NONCE: Len = Len::range(0, 1024);
const DATA: Len = Len::range(4, 36);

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

const RADIX: u64 = 10;

/// Alternating Feistel with the CBC-MAC round function of the FFX parameter collection A10. Digits are written most significant first.
fn crypt(enc: bool, _: u64, key: &[u8], tweak: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    check_digits(data, RADIX)?;
    let n = data.len();
    let s = n / 2;
    let c = aes(key)?;
    let rounds: u8 = match n {
        10.. => 12,
        6.. => 18,
        _ => 24,
    };
    // P = vers(2) | method | addition | radix | n | split | rounds | tweak length(8)
    let mut p = [
        0u8,
        1,
        2,
        1,
        RADIX as u8,
        n as u8,
        s as u8,
        rounds,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    p[8..].copy_from_slice(&(tweak.len() as u64).to_be_bytes());
    let mut q = Vec::from(tweak);
    while q.len() % 16 != 7 {
        q.push(0);
    }
    q.extend([0; 9]);
    let at = q.len() - 9;
    let r = u128::from(RADIX);
    let len = [s, n - s];
    // half[0] is changed in even rounds, half[1] in odd rounds
    let mut half = [
        num(data[..s].iter().rev(), RADIX),
        num(data[s..].iter().rev(), RADIX),
    ];
    for j in 0..rounds {
        let i = if enc { j } else { rounds - 1 - j };
        let h = usize::from(i % 2);
        q[at] = i;
        q[at + 1..].copy_from_slice(&(half[1 - h] as u64).to_be_bytes());
        let mut y = p;
        c(&mut y);
        for b in q.chunks_exact(16) {
            y.iter_mut().zip(b).for_each(|(x, z)| *x ^= z);
            c(&mut y);
        }
        let y = u128::from_be_bytes(y);
        let m = r.pow(len[h] as u32);
        let z = if len[h] <= 9 {
            y & u128::from(u64::MAX)
        } else {
            (y >> 64) % r.pow(len[h] as u32 - 9) * 1_000_000_000
                + (y & u128::from(u64::MAX)) % 1_000_000_000
        };
        half[h] = addmod(enc, half[h], z, m);
    }
    let mut out = vec![0u8; n];
    let (a, b) = out.split_at_mut(s);
    digits(half[0], RADIX, a.iter_mut().rev());
    digits(half[1], RADIX, b.iter_mut().rev());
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

/// Registry constructor. Parameter `radix` (10..=10, default 10).
pub fn new(params: &Params) -> Result<Box<dyn BlockMode>> {
    let p = params.opt_u64("radix")?.unwrap_or(10);
    if !(10..=10).contains(&p) {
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
        assert!(c.encrypt(&k, &[0; 0], &[255; 8]).is_err());
        assert!(c.encrypt(&k, &[0; 1025], &[1; 8]).is_err());
        assert!(c.encrypt(&k, &[0; 0], &[]).is_err());
    }
}
