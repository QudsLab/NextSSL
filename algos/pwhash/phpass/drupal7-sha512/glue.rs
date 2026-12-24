//! Adapter: Drupal 7 `$S$` password hash (phpass construction with SHA-512) -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! Format: `$S$`, one character for log2 of the rounds, 8 salt characters, the first 43 characters of the encoded SHA-512 value.
//! `derive` writes the stored string itself.

use nextssl_core::{ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value};
use sha2::{Digest, Sha512};

const SALT: Len = Len::fixed(8);
const PW_MAX: usize = 512;
const OUT: Len = Len::fixed(55);
const BAD: Error = Error::InvalidInput("not a valid drupal7-sha512 string");

const SPECS: [ParamSpec; 1] = [ParamSpec {
    name: "log2_rounds",
    ty: ParamType::U32,
    min: 7,
    max: 30,
    required: false,
    default: Some(15),
}];

const H64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// crypt-style base 64: three bytes, little-endian, least significant six bits first.
fn h64(b: &[u8]) -> String {
    let mut s = String::new();
    for c in b.chunks(3) {
        let v = c.iter().rev().fold(0u32, |v, x| v << 8 | u32::from(*x));
        for i in 0..=c.len() {
            s.push(H64[(v >> (6 * i) & 63) as usize] as char);
        }
    }
    s
}

fn h64_ok(s: &[u8]) -> bool {
    s.iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'/')
}

fn make(pw: &[u8], salt: &[u8], c: [u32; 2]) -> Result<String> {
    if !h64_ok(salt) {
        return Err(Error::InvalidInput("salt characters must be ./0-9A-Za-z"));
    }
    let text = core::str::from_utf8(salt).map_err(|_| BAD)?;
    let mut h = Sha512::new().chain_update(salt).chain_update(pw).finalize();
    for _ in 0..1u64 << c[0] {
        h = Sha512::new().chain_update(h).chain_update(pw).finalize();
    }
    let cost = H64[c[0] as usize] as char;
    Ok(format!("$S${cost}{text}{}", &h64(&h)[..43]))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    let b = s.strip_prefix("$S$").ok_or(BAD)?.as_bytes();
    if b.len() != 52 || !h64_ok(b) {
        return Err(BAD);
    }
    let c = H64.iter().position(|x| *x == b[0]).ok_or(BAD)?;
    Ok((b[1..9].to_vec(), [c as u32, 0]))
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
        Len::range(7, 30).check("log2_rounds", c[0] as usize)?;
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
    let c0 = match v.get("log2_rounds") {
        Some(Value::U32(c)) => *c,
        _ => return Err(Error::ParamType("log2_rounds")),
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 8]).is_err());
        assert!(h.hash(b"a", &[b'1'; 9]).is_err());
    }
}
