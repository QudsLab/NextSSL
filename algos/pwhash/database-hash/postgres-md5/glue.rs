//! Adapter: PostgreSQL stored MD5 password (`md5` + hex(MD5(password + user name))) -> nextssl `PwHash`.
//! Generated wiring, no crypto logic. Tier `broken`: root API only. PostgreSQL License.
//!
//! PostgreSQL `src/common/md5_common.c` `pg_md5_encrypt` and `src/common/md5.c` (verbatim C, symbols renamed
//! `nextssl__postgres_md5__*`). The salt is the USER NAME (1..=63 bytes, no zero byte); the password is 0..=65536 bytes
//! without zero bytes (PostgreSQL treats it as a C string). `derive` writes the 35-character value PostgreSQL stores
//! (`md5` + 32 lower-case hex); `hash` returns the self-contained form `$postgres-md5$USER$md5HEX` (the stored value does
//! not contain the user name, so `verify` needs it; the user name must be UTF-8 here).
use nextssl_core::{ct_eq, Error, Len, ParamSpec, Params, PwHash, Result, Sizes};

const SPECS: [ParamSpec; 0] = [];

/// The C side keeps its state in file-level statics: every call runs under this lock.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const PW_MAX: usize = 65536;
const USER_MAX: usize = 63;
const OUT: usize = 35;
const TAG: &str = "$postgres-md5$";

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__postgres_md5__shim_encrypt"]
        pub fn encrypt(
            pw: *const u8,
            pwlen: usize,
            user: *const u8,
            userlen: usize,
            out35: *mut u8,
        ) -> c_int;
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

fn stored(pw: &[u8], user: &[u8]) -> Result<[u8; OUT]> {
    Len::range(0, PW_MAX).check("password", pw.len())?;
    Len::range(1, USER_MAX).check("salt (user name)", user.len())?;
    if pw.contains(&0) || user.contains(&0) {
        return Err(Error::InvalidInput(
            "password and user name must not contain a zero byte",
        ));
    }
    let mut out = [0u8; OUT];
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    #[allow(unsafe_code)]
    // SAFETY: pw and user are readable for their lengths (checked above), out for 35 bytes; no pointer is kept.
    let rc = unsafe {
        ffi::encrypt(
            pw.as_ptr(),
            pw.len(),
            user.as_ptr(),
            user.len(),
            out.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(Error::Backend("postgres-md5 failed"));
    }
    Ok(out)
}

struct Impl;

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(Len::range(1, USER_MAX)),
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        let user = core::str::from_utf8(salt)
            .map_err(|_| Error::InvalidInput("user name must be UTF-8"))?;
        let s = stored(password, salt)?;
        let s = core::str::from_utf8(&s).map_err(|_| Error::Backend("postgres-md5 output"))?;
        Ok(format!("{TAG}{user}${s}"))
    }

    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        const BAD: Error = Error::InvalidInput("not a `$postgres-md5$USER$md5HEX` hash string");
        let rest = phc.strip_prefix(TAG).ok_or(BAD)?;
        let (user, h) = rest.rsplit_once('$').ok_or(BAD)?;
        let hb = h.as_bytes();
        if hb.len() != OUT || !h.starts_with("md5") || unhex(&hb[3..]).is_none() {
            return Err(BAD);
        }
        let mine = stored(password, user.as_bytes())?;
        Ok(ct_eq(&mine, h.to_ascii_lowercase().as_bytes()))
    }

    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(OUT).check("out", out.len())?;
        out.copy_from_slice(&stored(password, salt)?);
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], b"bob").is_err());
        assert!(h.hash(b"pw", b"").is_err());
        assert!(h.hash(b"pw", &[b'u'; USER_MAX + 1]).is_err());
        assert!(h.hash(b"p\0w", b"bob").is_err());
        assert!(h.hash(b"pw", b"b\0b").is_err());
        assert!(h.derive(b"pw", b"bob", &mut [0u8; OUT - 1]).is_err());
        assert!(h
            .verify(b"pw", "md5d41d8cd98f00b204e9800998ecf8427e")
            .is_err());
    }
}
