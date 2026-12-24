//! Adapter: Cisco ASA "encrypted" enable/user password (salted MD5) -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! The salt is the user name (empty for an enable password). Strings are `<user>:<16 characters>`: the 16 characters are the stored value.
//! Passwords over 32 bytes are refused.
//! `derive` writes the stored string itself.

use md5::{Digest, Md5};
use nextssl_core::{ct_eq, Error, Len, Params, PwHash, Result, Sizes};

const SALT: Len = Len::range(0, 64);
const PW_MAX: usize = 32;
const OUT: Len = Len::range(17, 81);
const BAD: Error = Error::InvalidInput("not a valid cisco-asa-md5 string");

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

fn make(pw: &[u8], user: &[u8], _c: [u32; 2]) -> Result<String> {
    let name = core::str::from_utf8(user).map_err(|_| BAD)?;
    if name.contains(':') {
        return Err(Error::InvalidInput("the user name must not contain ':'"));
    }
    let mut b = pw.to_vec();
    if !user.is_empty() && pw.len() < 28 {
        b.extend(user.iter().cycle().take(4));
    }
    b.resize(if b.len() > 16 { 32 } else { 16 }, 0);
    let d: Vec<u8> = Md5::digest(&b)
        .chunks(4)
        .flat_map(|c| c[..3].to_vec())
        .collect();
    Ok(format!("{name}:{}", h64(&d)))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    let (user, h) = s.rsplit_once(':').ok_or(BAD)?;
    if h.len() != 16 || !h64_ok(h.as_bytes()) {
        return Err(BAD);
    }
    Ok((user.as_bytes().to_vec(), [0, 0]))
}

fn check(pw: &[u8], salt: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", pw.len())?;
    SALT.check("salt", salt.len())?;
    if pw.contains(&0) {
        return Err(Error::InvalidInput(
            "the password must not contain a zero byte",
        ));
    }
    Ok(())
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
        if !phc.is_ascii() && false {
            return Err(BAD);
        }
        let (salt, c) = parse(phc)?;
        check(password, &salt)?;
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

/// Registry constructor. No parameters.
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let _ = params.validate(&[])?;
    Ok(Box::new(Impl { cost: [0, 0] }))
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 0]).is_err());
        assert!(h.hash(b"a", &[b'1'; 65]).is_err());
    }
}
