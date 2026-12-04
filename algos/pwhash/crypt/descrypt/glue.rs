//! Adapter: `pwhash` crate (traditional Unix DES crypt, Seventh Edition `crypt(3)`) -> nextssl `PwHash`.
//!
//! String form `<2 chars salt><11 chars hash>` (crypt Base64, `./0-9A-Za-z`, 13 characters in
//! total). Salt exactly 2 characters. The original reads only the first 8 password characters
//! and drops bit 7 of each; here a password longer than 8 bytes, or one holding a NUL or a
//! byte >= 0x80, is an error, never truncated or masked. The cost is fixed (25 DES iterations):
//! no parameters. `derive` is not offered (the crypt string is the only output form).

use nextssl_core::{ct_eq, Error, Len, Params, PwHash, Result, Sizes};

const SALT_LEN: usize = 2;
const PW_MAX: usize = 8;
const HASH_CHARS: usize = 11;

fn alphabet_ok(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'.' || c == b'/'
}

fn check_salt(salt: &[u8]) -> Result<()> {
    Len::fixed(SALT_LEN).check("salt", salt.len())?;
    if !salt.iter().all(|&c| alphabet_ok(c)) {
        return Err(Error::InvalidInput("des-crypt salt must use ./0-9A-Za-z"));
    }
    Ok(())
}

fn check_password(password: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", password.len())?;
    if password.iter().any(|&c| c == 0 || c >= 0x80) {
        return Err(Error::InvalidInput(
            "des-crypt password must be 7-bit ASCII without NUL",
        ));
    }
    Ok(())
}

#[allow(deprecated)] // pwhash marks every legacy crypt as deprecated for new passwords
fn run(password: &[u8], salt: &[u8]) -> Result<String> {
    let salt = core::str::from_utf8(salt).map_err(|_| Error::InvalidInput("salt"))?;
    pwhash::unix_crypt::hash_with(salt, password).map_err(|_| Error::Backend("des-crypt"))
}

struct Impl;

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(Len::fixed(SALT_LEN)),
            out: Some(Len::fixed(8)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        check_password(password)?;
        check_salt(salt)?;
        run(password, salt)
    }

    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        const BAD: Error = Error::InvalidInput("malformed des-crypt string");
        check_password(password)?;
        let b = phc.as_bytes();
        if !phc.is_ascii() || b.len() != SALT_LEN + HASH_CHARS || !b.iter().all(|&c| alphabet_ok(c))
        {
            return Err(BAD);
        }
        let mine = run(password, &b[..SALT_LEN])?;
        Ok(ct_eq(mine.as_bytes(), b))
    }

    fn derive(&self, _password: &[u8], _salt: &[u8], _out: &mut [u8]) -> Result<()> {
        Err(Error::Unsupported)
    }
}

/// Registry constructor. DES crypt takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn PwHash>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as J;
    use std::path::PathBuf;

    fn load(name: &str) -> J {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    #[test]
    fn all_kat_files() {
        let mut n = 0;
        for file in ["john-tests.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "descrypt");
            for v in doc["vectors"].as_array().unwrap() {
                let id = v["id"].as_str().unwrap();
                let hash = v["hash"].as_str().unwrap();
                let pw = v["password"].as_str().unwrap().as_bytes();
                let h = new(&Params::new()).unwrap();
                assert!(h.verify(pw, hash).unwrap(), "verify {file}/{id}");
                assert!(!h.verify(b"wrongpw", hash).unwrap(), "wrong pw {file}/{id}");
                assert_eq!(
                    h.hash(pw, &hash.as_bytes()[..SALT_LEN]).unwrap(),
                    hash,
                    "hash {file}/{id}"
                );
                n += 1;
            }
        }
        assert!(n >= 20, "too few KATs ran: {n}");
    }

    #[test]
    fn rejects_malformed_strings_and_bad_inputs() {
        let h = new(&Params::new()).unwrap();
        for bad in [
            "",
            "$",
            "$2$abc$def",
            "CCNf8Sbh3HDf",
            "CCNf8Sbh3HDfQQ",
            "CC@f8Sbh3HDfQ",
        ] {
            assert!(h.verify(b"x", bad).is_err(), "accepted {bad:?}");
        }
        assert!(h.hash(b"pw", b"b!").is_err());
        assert!(h.hash(b"pw", b"abc").is_err());
        // No silent truncation or masking of the password.
        assert!(h.hash(b"123456789", b"ab").is_err());
        assert!(h.hash(b"pw\0x", b"ab").is_err());
        assert!(h.hash(&[b'a', 0xE1], b"ab").is_err());
        assert!(
            h.derive(b"pw", b"ab", &mut [0u8; 8]).is_err(),
            "derive must be Unsupported"
        );
    }
}
