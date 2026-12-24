//! Adapter: HP-UX/Digital Unix `bigcrypt` (chained DES crypt, 8 characters per block) -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! Format: 2 salt characters, then 11 characters per 8 password characters; each block uses the first two characters of the previous hash as salt.
//! `derive` writes the stored string itself.

use nextssl_core::{ct_eq, Error, Len, Params, PwHash, Result, Sizes};
use pwhash::unix_crypt;

const SALT: Len = Len::fixed(2);
const PW_MAX: usize = 128;
const OUT: Len = Len::range(13, 178);
const BAD: Error = Error::InvalidInput("not a valid bigcrypt string");

fn h64_ok(s: &[u8]) -> bool {
    s.iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'/')
}

#[allow(deprecated)]
fn salt_text(salt: &[u8]) -> Result<&str> {
    if !h64_ok(salt) {
        return Err(Error::InvalidInput("salt characters must be ./0-9A-Za-z"));
    }
    core::str::from_utf8(salt).map_err(|_| BAD)
}

fn seven_bit(pw: &[u8]) -> Result<()> {
    if pw.is_ascii() {
        return Ok(());
    }
    Err(Error::InvalidInput(
        "8-bit password characters lose their top bit in DES crypt",
    ))
}

fn make(pw: &[u8], salt: &[u8], _c: [u32; 2]) -> Result<String> {
    seven_bit(pw)?;
    let mut out = unix(pw.get(..8).unwrap_or(pw), salt_text(salt)?)?;
    for c in pw.chunks(8).skip(1) {
        let at = out.len() - 11;
        let next = unix(c, &out[at..at + 2])?;
        out.push_str(&next[2..]);
    }
    Ok(out)
}

#[allow(deprecated)]
fn unix(pw: &[u8], salt: &str) -> Result<String> {
    unix_crypt::hash_with(salt, pw).map_err(|_| Error::Backend("DES crypt failed"))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    if s.len() < 13 || (s.len() - 2) % 11 != 0 || s.len() > 2 + 16 * 11 || !h64_ok(s.as_bytes()) {
        return Err(BAD);
    }
    Ok((s.as_bytes()[..2].to_vec(), [0, 0]))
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
        if !phc.is_ascii() && true {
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 2]).is_err());
        assert!(h.hash(b"a", &[b'1'; 3]).is_err());
    }
}
