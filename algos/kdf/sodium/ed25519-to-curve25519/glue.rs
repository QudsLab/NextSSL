//! Adapter: libsodium Ed25519 -> Curve25519 key conversion (verbatim C, symbols renamed `nextssl__ed25519_to_curve25519__*`) -> nextssl `Kdf`
//! (a deterministic 32-byte to 32-byte derivation). Glue only, no crypto logic. Enum parameter `input`: "secret"
//! (default; the 32-byte Ed25519 seed to the X25519 private key) or "public" (an Ed25519 public key to the X25519
//! public key; invalid or low-order points are an error). Salt and info are not accepted.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey};

const N: usize = 32;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__ed25519_to_curve25519__shim_public"]
        pub fn public(out: *mut u8, ed_pk: *const u8) -> c_int;
        #[link_name = "nextssl__ed25519_to_curve25519__shim_secret"]
        pub fn secret(out: *mut u8, seed: *const u8) -> c_int;
    }
}

struct Impl {
    public: bool,
}

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(N)),
            salt: Some(Len::fixed(0)),
            info: Some(Len::fixed(0)),
            out: Some(Len::fixed(N)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(N).check("key", ikm.len())?;
        Len::fixed(0).check("salt (unsupported)", salt.len())?;
        Len::fixed(0).check("info (unsupported)", info.len())?;
        Len::fixed(N).check("out", out.len())?;
        // SAFETY: input and output have exactly 32 bytes (checked); no pointer is kept.
        let rc = unsafe {
            if self.public {
                ffi::public(out.as_mut_ptr(), ikm.as_bytes().as_ptr())
            } else {
                ffi::secret(out.as_mut_ptr(), ikm.as_bytes().as_ptr())
            }
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::InvalidInput("not a usable Ed25519 key"));
        }
        Ok(())
    }
}

/// Registry constructor. Optional enum parameter `input`.
pub fn new(params: &Params) -> Result<Box<dyn Kdf>> {
    let public = match params.opt_str("input")? {
        None | Some("secret") => false,
        Some("public") => true,
        Some(_) => return Err(Error::ParamOutOfRange("input")),
    };
    Ok(Box::new(Impl { public }))
}
