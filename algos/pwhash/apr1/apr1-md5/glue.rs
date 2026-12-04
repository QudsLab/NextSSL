//! Adapter: Apache `$apr1$` password hash `apr_md5_encode` (apr-util, verbatim C, symbols renamed `nextssl__apr1_md5__*`) ->
//! nextssl `PwHash`. Glue only, no crypto logic. LEGACY (1000 rounds of MD5). The hash string is `$apr1$salt$hash`, not a
//! PHC string. Salt: 8 characters of `./0-9A-Za-z` for new hashes (verification accepts 1..=8). Password: 0..=1024 bytes
//! without zero bytes (the upstream takes a C string). `derive` writes the 37-character hash string.

use nextssl_core::{ct_eq, Error, Len, Params, PwHash, Result, Sizes, Zeroizing};

const SALT: usize = 8;
const OUT: usize = 37;
const PW_MAX: usize = 1024;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__apr1_md5__shim_hash"]
        pub fn hash(
            pw: *const u8,
            len: usize,
            salt: *const u8,
            saltlen: usize,
            out: *mut u8,
        ) -> c_int;
    }
}

fn check_password(pw: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", pw.len())?;
    if pw.contains(&0) {
        return Err(Error::InvalidInput(
            "the password must not contain a zero byte",
        ));
    }
    Ok(())
}

fn salt_ok(salt: &[u8]) -> bool {
    salt.iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'/')
}

/// `salt` has been checked (1..=8 characters of the alphabet).
#[allow(unsafe_code)]
fn run(password: &[u8], salt: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![0u8; OUT]);
    // SAFETY: password and salt are read for their lengths; out has room for the longest string (OUT bytes, 8-byte salt).
    let n = unsafe {
        ffi::hash(
            password.as_ptr(),
            password.len(),
            salt.as_ptr(),
            salt.len(),
            out.as_mut_ptr(),
        )
    };
    let n = usize::try_from(n).map_err(|_| Error::Backend("apr1 failed"))?;
    if n > OUT {
        return Err(Error::Backend("apr1 failed"));
    }
    out.truncate(n);
    Ok(out)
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
        let mut out = [0u8; OUT];
        self.derive(password, salt, &mut out)?;
        String::from_utf8(out.to_vec()).map_err(|_| Error::Backend("apr1 output"))
    }

    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        check_password(password)?;
        let bad = Error::InvalidInput("not an apr1 hash string");
        let rest = phc.strip_prefix("$apr1$").ok_or(bad.clone())?;
        let (salt, tail) = rest.split_once('$').ok_or(bad.clone())?;
        if salt.is_empty() || salt.len() > SALT || !salt_ok(salt.as_bytes()) || tail.len() != 22 {
            return Err(bad);
        }
        let out = run(password, salt.as_bytes())?;
        Ok(ct_eq(&out, phc.as_bytes()))
    }

    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
        check_password(password)?;
        Len::fixed(SALT).check("salt", salt.len())?;
        Len::fixed(OUT).check("out", out.len())?;
        if !salt_ok(salt) {
            return Err(Error::InvalidInput("salt characters must be ./0-9A-Za-z"));
        }
        let h = run(password, salt)?;
        if h.len() != OUT {
            return Err(Error::Backend("apr1 output"));
        }
        out.copy_from_slice(&h);
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn PwHash>> {
    Ok(Box::new(Impl))
}
