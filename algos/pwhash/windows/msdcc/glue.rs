//! Adapter: Microsoft Domain Cached Credentials v1 (MS-Cache: MD4(MD4(UTF-16 password) || UTF-16 user)) -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! The salt is the user name (lower-cased inside). String form as in John the Ripper: `M$<user>#<hex>`.
//! `derive` writes the stored string itself.

use md4::{Digest, Md4};
use nextssl_core::{ct_eq, Error, Len, Params, PwHash, Result, Sizes};

const SALT: Len = Len::range(1, 128);
const PW_MAX: usize = 512;
const OUT: Len = Len::range(36, 163);
const BAD: Error = Error::InvalidInput("not a valid msdcc string");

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

fn u16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn dcc1(pw: &[u8], user: &str) -> Result<([u8; 16], Vec<u8>)> {
    let pw =
        core::str::from_utf8(pw).map_err(|_| Error::InvalidInput("the password must be UTF-8"))?;
    let salt = u16le(&user.to_lowercase());
    let nt = Md4::digest(u16le(pw));
    Ok((
        Md4::new()
            .chain_update(nt)
            .chain_update(&salt)
            .finalize()
            .into(),
        salt,
    ))
}

fn make(pw: &[u8], user: &[u8], _c: [u32; 2]) -> Result<String> {
    let user = core::str::from_utf8(user).map_err(|_| BAD)?;
    let (h, _) = dcc1(pw, user)?;
    Ok(format!("M${user}#{}", hex(&h, false)))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    let (user, h) = s
        .strip_prefix("M$")
        .and_then(|r| r.rsplit_once('#'))
        .ok_or(BAD)?;
    if h.len() != 32 {
        return Err(BAD);
    }
    Ok((user.as_bytes().to_vec(), [0, 0]))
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 1]).is_err());
        assert!(h.hash(b"a", &[b'1'; 129]).is_err());
    }
}
