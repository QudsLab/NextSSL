//! Adapter: PBKDF1 with SHA-1 (RFC 8018 section 5.1) (Botan 2.19.5, verbatim amalgamation, namespace renamed) -> nextssl `Kdf`.
//! Generated wiring, no crypto logic. ikm = password, salt (8 bytes or more), info must be empty; parameter `iterations`.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const IKM_MAX: usize = 1 << 16;
const SALT_MAX: usize = 1 << 16;
const OUT_MAX: usize = 20;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__pbkdf1_sha1__derive"]
        pub fn derive(
            out: *mut u8,
            outlen: usize,
            secret: *const u8,
            secretlen: usize,
            salt: *const u8,
            saltlen: usize,
            iterations: u32,
        ) -> c_int;
    }
}

struct Impl {
    iterations: u32,
}

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(1, IKM_MAX)),
            salt: Some(Len::range(8, SALT_MAX)),
            info: Some(Len::fixed(0)),
            out: Some(Len::range(1, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, IKM_MAX).check("ikm", ikm.len())?;
        Len::range(8, SALT_MAX).check("salt", salt.len())?;
        Len::fixed(0).check("info", info.len())?;
        Len::range(1, OUT_MAX).check("out", out.len())?;
        // SAFETY: every pointer comes from a live slice and is used only for the length passed with it.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::derive(
                out.as_mut_ptr(),
                out.len(),
                ikm.as_bytes().as_ptr(),
                ikm.len(),
                salt.as_ptr(),
                salt.len(),
                self.iterations,
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("botan kdf"));
        }
        Ok(())
    }
}

/// Registry constructor. Parameter `iterations` (default 1000).
pub fn new(params: &Params) -> Result<Box<dyn Kdf>> {
    let iterations = params.get_u64("iterations").unwrap_or(1000);
    if !(1..=10_000_000).contains(&iterations) {
        return Err(Error::ParamOutOfRange("iterations"));
    }
    Ok(Box::new(Impl {
        iterations: iterations as u32,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// Published vectors (Botan test data).
    #[test]
    fn published_vectors() {
        let doc: &[(&str, &str, u32, &str)] = &[
            (
                "66746c6b6662786474626a62766c6c7662776977",
                "40ac5837560251c275af5e30a6a3074e57ced38e",
                6,
                "768b277dc970f912dbdd3edad48ad2f065d25d",
            ),
            (
                "786e736f736d6b766867677a7370636e63706f63",
                "7008a9dc1b9a81470a2360275c19dab77f716824",
                6,
                "4d90e846a4b6aaa02ac548014a00e97e506b2afb",
            ),
            (
                "6f74696c71776c756b717473",
                "ccfc44c09339040e55d3f7f76ca6ef838fde928717241deb9ac1a4ef45a27711",
                2001,
                "71ed1a995e693efcd33155935e800037da74ea28",
            ),
            (
                "6b7a6e657166666c6274767374686e6663746166",
                "8108883fc04a01feb10661651516425dad1c93e0",
                10000,
                "f345fb8fbd880206b650266661f6",
            ),
            (
                "716b78686c7170656d7868796b6d7975636a626f",
                "bc8bc53d4604977c3adb1d19c15e87b77a84c2f6",
                10000,
                "2d54dfed0c7ef7d20b0945ba414a",
            ),
        ];
        for (secret, salt, iterations, output) in doc {
            let mut p = Params::new();
            p.set(
                "iterations",
                nextssl_core::Value::U64(u64::from(*iterations)),
            );
            let k = new(&p).unwrap();
            let secret = unhex(secret);
            let key = SymmetricKey::from_bytes(&secret, Len::range(1, IKM_MAX)).unwrap();
            let mut out = vec![0u8; output.len() / 2];
            k.derive(&key, &unhex(salt), b"", &mut out).unwrap();
            assert_eq!(out, unhex(output));
        }
        let k = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; 16], Len::range(1, IKM_MAX)).unwrap();
        assert!(k.derive(&key, b"12345678", b"info", &mut [0u8; 8]).is_err());
    }
}
