//! Adapter: MS SQL Server 2000 password hash (`0x0100` + salt + SHA-1(UTF-16LE password) + SHA-1(UTF-16LE upper-cased password)) -> nextssl `PwHash`.
//! Generated wiring, no crypto logic. Tier `broken`: root API only. John the Ripper (GPL-2.0-or-later, relaxed per-file terms): `copyleft` feature.
//!
//! John the Ripper `mssql05` (mixed-case half) and `mssql` (upper-case half) format plugins, verbatim C, symbols renamed
//! `nextssl__mssql2000__*`; the SHA-1 is the verbatim OpenSSL of `nextssl-ossl-min`. Salt: 4 bytes. Password: 0..=25 ASCII
//! bytes without zero bytes (the plugins' PLAINTEXT_LENGTH; they run in single-byte mode, so non-ASCII is refused).
//! `hash` = `derive` = the 94-character SQL Server 2000 value `0x0100` + salt + mixed-case digest + upper-case digest.
extern crate nextssl_ossl_min as _;
use nextssl_core::{ct_eq, Error, Len, ParamSpec, Params, PwHash, Result, Sizes};

const SPECS: [ParamSpec; 0] = [];

/// The C side keeps its state in file-level statics: every call runs under this lock.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const PW_MAX: usize = 25;
const SALT: usize = 4;
const OUT: usize = 94;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__mssql2000__shim_mixed"]
        pub fn mixed(pw: *const u8, len: usize, salt: *const u8, out20: *mut u8) -> c_int;
        #[link_name = "nextssl__mssql2000__shim_upper"]
        pub fn upper(pw: *const u8, len: usize, salt: *const u8, out20: *mut u8) -> c_int;
    }
}

fn nib(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn unhex(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    s.chunks(2)
        .map(|c| Some((nib(c[0])? << 4) | nib(c[1])?))
        .collect()
}

fn hex(b: &[u8], upper: bool) -> String {
    let t: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(t[(x >> 4) as usize] as char);
        s.push(t[(x & 15) as usize] as char);
    }
    s
}

fn check_password(pw: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", pw.len())?;
    if pw.contains(&0) {
        return Err(Error::InvalidInput(
            "the password must not contain a zero byte",
        ));
    }
    if !pw.is_ascii() {
        return Err(Error::InvalidInput(
            "only ASCII passwords are supported (the upstream plugin runs in single-byte mode)",
        ));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn stored(pw: &[u8], salt: &[u8]) -> Result<String> {
    check_password(pw)?;
    Len::fixed(SALT).check("salt", salt.len())?;
    let mut mixed = [0u8; 20];
    let mut upper = [0u8; 20];
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: pw is readable for pw.len() bytes, salt for 4, each out for 20 (all checked above); no pointer is kept.
    let rc = unsafe {
        let a = ffi::mixed(pw.as_ptr(), pw.len(), salt.as_ptr(), mixed.as_mut_ptr());
        let b = ffi::upper(pw.as_ptr(), pw.len(), salt.as_ptr(), upper.as_mut_ptr());
        if a != 0 {
            a
        } else {
            b
        }
    };
    if rc != 0 {
        return Err(Error::Backend("mssql2000 failed"));
    }
    let mut s = String::from("0x0100");
    s.push_str(&hex(salt, true));
    s.push_str(&hex(&mixed, true));
    s.push_str(&hex(&upper, true));
    Ok(s)
}

struct Impl;

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(Len::fixed(SALT)),
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        stored(password, salt)
    }

    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        check_password(password)?;
        let b = phc.as_bytes();
        if b.len() != OUT || !phc.starts_with("0x0100") {
            return Err(Error::InvalidInput("not an MS SQL 2000 hash string"));
        }
        let salt = unhex(&b[6..14]).ok_or(Error::InvalidInput("not an MS SQL 2000 hash string"))?;
        unhex(&b[14..]).ok_or(Error::InvalidInput("not an MS SQL 2000 hash string"))?;
        let mine = stored(password, &salt)?;
        Ok(ct_eq(
            mine.as_bytes(),
            phc.to_ascii_uppercase().replacen("0X", "0x", 1).as_bytes(),
        ))
    }

    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(OUT).check("out", out.len())?;
        out.copy_from_slice(stored(password, salt)?.as_bytes());
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let _ = params.validate(&SPECS)?;
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod kat_vectors {
    use super::*;

    fn unhex_t(s: &str) -> Vec<u8> {
        super::unhex(s.as_bytes()).unwrap()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let h = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 8);
        for v in vectors {
            let id = v["id"].as_str().unwrap();
            let pw = unhex_t(v["password_hex"].as_str().unwrap());
            let salt = unhex_t(v["salt_hex"].as_str().unwrap());
            let phc = v["phc"].as_str().unwrap();
            let stored = v["stored"].as_str().unwrap();
            assert_eq!(h.hash(&pw, &salt).unwrap(), phc, "{id}: hash");
            assert!(h.verify(&pw, phc).unwrap(), "{id}: verify");
            let mut wrong = pw.clone();
            match wrong.first_mut() {
                Some(c) => *c = if *c == b'x' { b'y' } else { b'x' },
                None => wrong.push(b'x'),
            }
            assert!(
                !h.verify(&wrong, phc).unwrap(),
                "{id}: wrong password accepted"
            );
            let mut out = vec![0u8; stored.len()];
            h.derive(&pw, &salt, &mut out).unwrap();
            assert_eq!(out, stored.as_bytes(), "{id}: derive");
        }
    }

    #[test]
    fn refuses_bad_input() {
        let h = new(&Params::new()).unwrap();
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[0u8; SALT]).is_err());
        assert!(h.hash(b"pw", &[0u8; SALT - 1]).is_err());
        assert!(h.hash(b"p\0w", &[0u8; SALT]).is_err());
        assert!(h.hash("p\u{e9}".as_bytes(), &[0u8; SALT]).is_err());
        assert!(h.derive(b"pw", &[0u8; SALT], &mut [0u8; OUT - 1]).is_err());
        assert!(h.verify(b"pw", "0x0100").is_err());
    }
}
