//! Adapter: RFC 3657 Camellia key wrap (OpenSSL `CRYPTO_128_wrap`/`CRYPTO_128_unwrap` with OpenSSL Camellia,
//! verbatim C, symbols renamed `nextssl__camellia_key_wrap__*`) -> nextssl `BlockMode`. Glue only, no crypto logic.
//! The RFC 3394 algorithm with the default IV: KEK 16, 24 or 32 bytes, no nonce, key data a multiple of 8 bytes and at
//! least 16; the wrapped key is 8 bytes longer. A failed integrity check on unwrap is `AuthenticationFailed`.

extern crate nextssl_ossl_min as _;
use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

/// `CRYPTO128_WRAP_MAX` of wrap128.c
const DATA_MAX: usize = 1 << 31;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__camellia_key_wrap__shim_kw"]
        pub fn kw(
            wrap: c_int,
            kek: *const u8,
            keklen: c_int,
            input: *const u8,
            inlen: usize,
            out: *mut u8,
        ) -> usize;
    }
}

fn check(key: &SymmetricKey, nonce: &[u8], data: &[u8], min: usize) -> Result<()> {
    if ![16, 24, 32].contains(&key.len()) {
        return Err(Error::InvalidLength {
            what: "key (16, 24 or 32 bytes)",
            got: key.len(),
            min: 16,
            max: 32,
        });
    }
    Len::fixed(0).check("nonce", nonce.len())?;
    Len::range(min, DATA_MAX).check("data", data.len())?;
    if data.len() % 8 != 0 {
        return Err(Error::InvalidInput(
            "camellia-key-wrap: data must be a multiple of 8 bytes",
        ));
    }
    Ok(())
}

struct Kw;

impl BlockMode for Kw {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(16, 32)),
            nonce: Some(Len::fixed(0)),
            block: Some(Len::fixed(16)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        check(key, nonce, pt, 16)?;
        let mut out = vec![0u8; pt.len() + 8];
        // SAFETY: key is 16/24/32 bytes, pt pt.len() bytes, out pt.len() + 8 bytes (all the callee writes); no pointer
        // is kept.
        let n = unsafe {
            ffi::kw(
                1,
                key.as_bytes().as_ptr(),
                key.len() as i32,
                pt.as_ptr(),
                pt.len(),
                out.as_mut_ptr(),
            )
        };
        if n != out.len() {
            return Err(Error::Backend("camellia-key-wrap: wrap failed"));
        }
        Ok(out)
    }

    #[allow(unsafe_code)]
    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check(key, nonce, ct, 24)?;
        let mut out = Zeroizing::new(vec![0u8; ct.len()]);
        // SAFETY: key is 16/24/32 bytes, ct ct.len() bytes, out ct.len() bytes (the callee writes ct.len() - 8 and uses
        // the buffer as scratch); no pointer is kept.
        let n = unsafe {
            ffi::kw(
                0,
                key.as_bytes().as_ptr(),
                key.len() as i32,
                ct.as_ptr(),
                ct.len(),
                out.as_mut_ptr(),
            )
        };
        if n != ct.len() - 8 {
            // `out` is wiped on drop (the upstream also clears it on a failed check)
            return Err(Error::AuthenticationFailed);
        }
        out.truncate(n);
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Kw))
}

#[cfg(test)]
mod kat_vectors {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let m = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 6);
        for v in vectors {
            let kb = unhex(v["key_hex"].as_str().unwrap());
            let key = SymmetricKey::from_bytes(&kb, Len::fixed(kb.len())).unwrap();
            let (pt, ct) = (
                unhex(v["pt_hex"].as_str().unwrap()),
                unhex(v["ct_hex"].as_str().unwrap()),
            );
            assert_eq!(m.encrypt(&key, &[], &pt).unwrap(), ct, "{}", v["id"]);
            assert_eq!(
                &m.decrypt(&key, &[], &ct).unwrap()[..],
                &pt[..],
                "{}",
                v["id"]
            );
            let mut bad = ct.clone();
            bad[3] ^= 1;
            assert_eq!(
                m.decrypt(&key, &[], &bad).unwrap_err(),
                Error::AuthenticationFailed
            );
        }
    }

    #[test]
    fn refuses_bad_input() {
        let m = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; 16], Len::fixed(16)).unwrap();
        assert!(m.encrypt(&key, &[], &[0; 8]).is_err());
        assert!(m.encrypt(&key, &[], &[0; 20]).is_err());
        assert!(m.encrypt(&key, &[0], &[0; 16]).is_err());
        let k20 = SymmetricKey::from_bytes(&[1u8; 20], Len::fixed(20)).unwrap();
        assert!(m.encrypt(&k20, &[], &[0; 16]).is_err());
    }
}
