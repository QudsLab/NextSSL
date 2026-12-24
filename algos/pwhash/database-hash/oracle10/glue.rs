//! Adapter: Oracle 7-10g DES password hash (DES-CBC of UTF-16BE USERNAME+PASSWORD, upper-cased, under the fixed key 0123456789ABCDEF, then re-keyed with the result) -> nextssl `PwHash`.
//! Generated wiring, no crypto logic. Tier `broken`: root API only. John the Ripper (GPL-2.0-or-later, relaxed per-file terms): `copyleft` feature.
//!
//! John the Ripper `oracle` format plugin, verbatim C, symbols renamed `nextssl__oracle10__*`; DES is the verbatim OpenSSL
//! of `nextssl-ossl-min`. The salt is the USER NAME (1..=30 ASCII bytes); the password is 0..=120 ASCII bytes (both are
//! upper-cased by the plugin; no zero bytes; non-ASCII is refused, the plugin runs in single-byte mode).
//! `derive` writes the 16 upper-case hex characters Oracle stores; `hash` returns the self-contained JtR form
//! `O$USER#HEX16` (the stored value does not contain the user name, so `verify` needs it).
extern crate nextssl_ossl_min as _;
use nextssl_core::{ct_eq, Error, Len, ParamSpec, Params, PwHash, Result, Sizes};

const SPECS: [ParamSpec; 0] = [];

/// The C side keeps its state in file-level statics: every call runs under this lock.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

const PW_MAX: usize = 120;
const USER_MAX: usize = 30;
const OUT: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__oracle10__shim_digest"]
        pub fn digest(
            pw: *const u8,
            pwlen: usize,
            user: *const u8,
            userlen: usize,
            out8: *mut u8,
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

fn check(pw: &[u8], user: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", pw.len())?;
    Len::range(1, USER_MAX).check("salt (user name)", user.len())?;
    if pw.contains(&0) || user.contains(&0) {
        return Err(Error::InvalidInput(
            "password and user name must not contain a zero byte",
        ));
    }
    if !pw.is_ascii() || !user.is_ascii() {
        return Err(Error::InvalidInput(
            "only ASCII is supported (the upstream plugin runs in single-byte mode)",
        ));
    }
    Ok(())
}

fn digest(pw: &[u8], user: &[u8]) -> Result<String> {
    check(pw, user)?;
    let mut d = [0u8; 8];
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    #[allow(unsafe_code)]
    // SAFETY: pw and user are readable for their lengths (checked above), d for 8 bytes; no pointer is kept.
    let rc = unsafe {
        ffi::digest(
            pw.as_ptr(),
            pw.len(),
            user.as_ptr(),
            user.len(),
            d.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(Error::Backend("oracle10 failed"));
    }
    Ok(hex(&d, true))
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
        let d = digest(password, salt)?;
        let user = core::str::from_utf8(salt).map_err(|_| Error::InvalidInput("user name"))?;
        Ok(format!("O${}#{d}", user.to_ascii_uppercase()))
    }

    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        const BAD: Error = Error::InvalidInput("not an Oracle `O$USER#HEX16` hash string");
        let rest = phc.strip_prefix("O$").ok_or(BAD)?;
        let (user, h) = rest.rsplit_once('#').ok_or(BAD)?;
        if h.len() != OUT || unhex(h.as_bytes()).is_none() {
            return Err(BAD);
        }
        let mine = digest(password, user.as_bytes())?;
        Ok(ct_eq(mine.as_bytes(), h.to_ascii_uppercase().as_bytes()))
    }

    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(OUT).check("out", out.len())?;
        out.copy_from_slice(digest(password, salt)?.as_bytes());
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], b"scott").is_err());
        assert!(h.hash(b"tiger", b"").is_err());
        assert!(h.hash(b"tiger", &[b'U'; USER_MAX + 1]).is_err());
        assert!(h.hash(b"ti\0ger", b"scott").is_err());
        assert!(h.hash("t\u{e9}".as_bytes(), b"scott").is_err());
        assert!(h.derive(b"tiger", b"scott", &mut [0u8; OUT - 1]).is_err());
        assert!(h.verify(b"tiger", "F894844C34402B67").is_err());
    }
}
