//! Adapter: TLS 1.0/1.1 PRF (RFC 4346 section 5, P_MD5 xor P_SHA-1) (Botan 2.19.5, verbatim amalgamation, namespace renamed) -> nextssl `Kdf`.
//! Generated wiring, no crypto logic. ikm = secret, salt = label || seed, info must be empty.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const IKM_MAX: usize = 1 << 16;
const SALT_MAX: usize = 1 << 16;
const OUT_MAX: usize = 65536;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__tls10_prf__derive"]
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
            salt: Some(Len::range(0, SALT_MAX)),
            info: Some(Len::fixed(0)),
            out: Some(Len::range(1, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, IKM_MAX).check("ikm", ikm.len())?;
        Len::range(0, SALT_MAX).check("salt", salt.len())?;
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

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Impl { iterations: 0 }))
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
                "6c81af87abd86be83c37ce981f6bfe11bd53a8",
                "a6d455cb1b2929e43d63cce55ce89d66f252549729c19c1511",
                0,
                "a8",
            ),
            (
                "6bb61d34af2bccf45a850850bcde35e55a92ba",
                "510194c9c9f90d98452fb914f636d5e5297c",
                0,
                "5e75",
            ),
            (
                "3cc54f5f3ef82c93ce60eb62dc9df005280dd1",
                "7fc24d382379a9cd54d53458947cb28e298a1dcc5eb2556f71acac1b",
                0,
                "706f52",
            ),
            (
                "bd3462dc587dfa992ae48bd7643b62a9971928",
                "9f6fafed1f241a1e40adeaf2ad80",
                0,
                "841d7339",
            ),
            (
                "1235a061fa3867b8e51511d1e672ce141e2fa6",
                "1026b9224fc59706beadae58ebd161fd2eac",
                0,
                "d856787d41",
            ),
            (
                "63a22c3c7c5651103648f5cfc9764a7bde821f",
                "512fbf47d9da2915",
                0,
                "f13096feed6e",
            ),
            (
                "aa15082f10f25ec4f96dffe9dc3d80bba6361b",
                "519b87db85fbe92fb4070f3bef6e3d97df69b66061eb83b4a334e8eedc0f8e",
                0,
                "b637fcade57896",
            ),
            (
                "775b727ce679b8696171c7be60fc2e3f4de516",
                "453c2549058b063c83e8b85e5cef3570df51b7d79b486f4f33",
                0,
                "3431016193616501",
            ),
            (
                "ab299ad69dc581f13d86562ae2be8b08015ff8",
                "5569fc",
                0,
                "a624cc363499b1ea64",
            ),
            (
                "ae4947624d877916e5b01eddab8e4cdc817630",
                "7fde51efb4044017c95e3608f8fb6f",
                0,
                "5b908eb5b2a7f115cf57",
            ),
            (
                "4f13eb6fbe1fa2fcd7b5b21c9f20980d1986a4",
                "514dbce520ab34",
                0,
                "ee73eee90e35af2bc3575d",
            ),
            (
                "41bc094049008cbae99cac0ba901d0b2dd15df",
                "cb6c0544ff8cf74c71e910f2220d54c509dc442cb3",
                0,
                "bd859dae2729a348774146b5",
            ),
        ];
        for (secret, salt, iterations, output) in doc {
            let mut p = Params::new();
            let _ = (iterations, &mut p);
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
