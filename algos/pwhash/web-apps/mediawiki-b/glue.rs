//! Adapter: MediaWiki `$B$` password hash (MD5(salt || "-" || hex(MD5(password)))) -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! Format: `$B$<salt>$<hex>`; MediaWiki uses a random decimal number as salt.
//! `derive` writes the stored string itself.

use md5::{Digest, Md5};
use nextssl_core::{ct_eq, Error, Len, Params, PwHash, Result, Sizes};

const SALT: Len = Len::range(1, 64);
const PW_MAX: usize = 1024;
const OUT: Len = Len::range(37, 100);
const BAD: Error = Error::InvalidInput("not a valid mediawiki-b string");

fn hex(b: &[u8], upper: bool) -> String {
    let t: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    b.iter()
        .flat_map(|x| {
            [
                t[usize::from(x >> 4)] as char,
                t[usize::from(x & 15)] as char,
            ]
        })
        .collect()
}

fn make(pw: &[u8], salt: &[u8], _c: [u32; 2]) -> Result<String> {
    if !salt.iter().all(u8::is_ascii_alphanumeric) {
        return Err(Error::InvalidInput("salt characters must be 0-9A-Za-z"));
    }
    let salt = core::str::from_utf8(salt).map_err(|_| BAD)?;
    let h = Md5::digest(format!("{salt}-{}", hex(&Md5::digest(pw), false)));
    Ok(format!("$B${salt}${}", hex(&h, false)))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    let (salt, h) = s
        .strip_prefix("$B$")
        .and_then(|r| r.split_once('$'))
        .ok_or(BAD)?;
    if h.len() != 32 {
        return Err(BAD);
    }
    Ok((salt.as_bytes().to_vec(), [0, 0]))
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 1]).is_err());
        assert!(h.hash(b"a", &[b'1'; 65]).is_err());
    }
}
