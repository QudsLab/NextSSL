//! Adapter: passlib `$bcrypt-sha256$` version 2 (HMAC-SHA256 prehash, then bcrypt) -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! Format: `$bcrypt-sha256$v=2,t=2b,r=<cost>$<salt 22>$<hash 31>`. Passwords of any length keep their full entropy (no 72-byte limit).
//! `derive` writes the stored string itself.

use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use nextssl_core::{ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value};
use sha2::Sha256;

const SALT: Len = Len::fixed(16);
const PW_MAX: usize = 4096;
const OUT: Len = Len::range(85, 86);
const BAD: Error = Error::InvalidInput("not a valid bcrypt-sha256 string");

const SPECS: [ParamSpec; 1] = [ParamSpec {
    name: "cost",
    ty: ParamType::U32,
    min: 4,
    max: 16,
    required: false,
    default: Some(12),
}];

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Decimal number without sign or leading zeros.
fn num(s: &str) -> Option<u32> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

const B64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::BCRYPT,
    base64::engine::general_purpose::NO_PAD,
);

/// The bcrypt password is base64(HMAC-SHA256(key = salt text, password)).
fn make(pw: &[u8], salt: &[u8], c: [u32; 2]) -> Result<String> {
    let raw: [u8; 16] = salt.try_into().map_err(|_| BAD)?;
    let text = B64.encode(raw);
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(text.as_bytes())
        .map_err(|_| Error::Backend("hmac"))?;
    m.update(pw);
    let key = b64(&m.finalize().into_bytes());
    let h = bcrypt::non_truncating_hash_with_salt(key.as_bytes(), c[0], raw)
        .map_err(|_| Error::Backend("bcrypt failed"))?;
    let s = h.format_for_version(bcrypt::Version::TwoB);
    let tail = s.get(29..).ok_or(Error::Backend("bcrypt output"))?;
    Ok(format!("$bcrypt-sha256$v=2,t=2b,r={}${text}${tail}", c[0]))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    let f: Vec<&str> = s
        .strip_prefix("$bcrypt-sha256$v=2,t=2b,r=")
        .ok_or(BAD)?
        .split('$')
        .collect();
    let [r, salt, tail] = f[..] else {
        return Err(BAD);
    };
    if salt.len() != 22 || tail.len() != 31 {
        return Err(BAD);
    }
    Ok((B64.decode(salt).map_err(|_| BAD)?, [num(r).ok_or(BAD)?, 0]))
}

fn check(pw: &[u8], salt: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", pw.len())?;
    SALT.check("salt", salt.len())
}

struct Impl {
    cost: [u32; 2],
}

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(SALT),
            out: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        check(password, salt)?;
        make(password, salt, self.cost)
    }

    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        if !phc.is_ascii() && true {
            return Err(BAD);
        }
        let (salt, c) = parse(phc)?;
        check(password, &salt)?;
        Len::range(4, 16).check("cost", c[0] as usize)?;
        let mine = make(password, &salt, c)?;
        Ok(ct_eq(mine.as_bytes(), phc.as_bytes()))
    }

    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
        let s = self.hash(password, salt)?;
        if out.len() != s.len() {
            return Err(Error::BadOutputLen {
                expected: s.len(),
                got: out.len(),
            });
        }
        out.copy_from_slice(s.as_bytes());
        Ok(())
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let v = params.validate(&SPECS)?;
    let c0 = match v.get("cost") {
        Some(Value::U32(c)) => *c,
        _ => return Err(Error::ParamType("cost")),
    };
    Ok(Box::new(Impl { cost: [c0, 0] }))
}

#[cfg(test)]
mod kat {
    use super::*;

    fn bytes(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let (pw, salt) = (bytes(&v["password_hex"]), bytes(&v["salt_hex"]));
            let phc = v["phc"].as_str().unwrap();
            let c: Vec<u32> = v["cost"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_u64().unwrap() as u32)
                .collect();
            let h = Impl { cost: [c[0], c[1]] };
            if v["verify_only"].as_bool() != Some(true) {
                assert_eq!(h.hash(&pw, &salt).unwrap(), phc, "{id}: hash");
                let mut out = vec![0u8; phc.len()];
                h.derive(&pw, &salt, &mut out).unwrap();
                assert_eq!(out, phc.as_bytes(), "{id}: derive");
            }
            let h = new(&Params::new()).unwrap();
            assert_eq!(h.verify(&pw, phc), Ok(true), "{id}: verify");
            assert_eq!(h.verify(b"wrong!", phc), Ok(false), "{id}: wrong password");
        }
    }

    #[test]
    fn refuses_bad_input() {
        let h = new(&Params::new()).unwrap();
        for s in ["", "$", "x$y", "$$$$", "\u{e9}"] {
            assert!(h.verify(b"a", s).is_err(), "{s}");
        }
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 16]).is_err());
        assert!(h.hash(b"a", &[b'1'; 17]).is_err());
    }
}
