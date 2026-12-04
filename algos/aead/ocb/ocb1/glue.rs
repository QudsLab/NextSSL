//! Adapter: OCB1-AES-128 (Krovetz/Rogaway reference code v0.9, verbatim C, symbols renamed `nextssl__ocb1__*`)
//! -> nextssl `Aead`. Key 16 bytes, nonce 16 bytes, tag 16 bytes. OCB1 has no associated data: a non-empty `aad`
//! is an explicit error, never ignored. `seal` returns `ciphertext || tag`. Generated wiring, no crypto logic.
//! UNTESTED (not yet compiled).

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: usize = 16;
const NONCE: usize = 16;
const TAG: usize = 16;
/// The reference counts bytes in `unsigned`; stay clear of the top.
const MAX_MSG: usize = 0xFFFF_FFF0;

mod ffi {
    #![allow(unsafe_code)]
    extern "C" {
        #[link_name = "nextssl__ocb1__shim_seal"]
        pub fn seal(
            key: *const u8,
            nonce: *const u8,
            pt: *const u8,
            len: u32,
            ct_out: *mut u8,
            tag_out: *mut u8,
        ) -> i32;
        #[link_name = "nextssl__ocb1__shim_open"]
        pub fn open(
            key: *const u8,
            nonce: *const u8,
            ct: *const u8,
            len: u32,
            tag_in: *const u8,
            pt_out: *mut u8,
        ) -> i32;
    }
}

struct A;

impl A {
    fn check(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8]) -> Result<()> {
        Len::fixed(KEY).check("key", key.len())?;
        Len::fixed(NONCE).check("nonce", nonce.len())?;
        if !aad.is_empty() {
            return Err(Error::InvalidInput(
                "OCB1 has no associated data; aad must be empty",
            ));
        }
        Ok(())
    }
}

impl Aead for A {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY)),
            nonce: Some(Len::fixed(NONCE)),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.check(key, nonce, aad)?;
        if pt.len() > MAX_MSG {
            return Err(Error::InvalidInput("plaintext too long"));
        }
        let mut out = vec![0u8; pt.len() + TAG];
        let (ct, tag) = out.split_at_mut(pt.len());
        // SAFETY: key and nonce are valid for 16 bytes (checked above) and only read; `pt` is a live slice of
        // `pt.len()` bytes (read only, length fits u32); `ct` has exactly pt.len() bytes and `tag` 16 bytes, which is
        // all the callee writes; the callee copies everything into its own buffers and keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::seal(
                key.as_bytes().as_ptr(),
                nonce.as_ptr(),
                pt.as_ptr(),
                pt.len() as u32,
                ct.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("seal failed"));
        }
        Ok(out)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.check(key, nonce, aad)?;
        Len::range(TAG, MAX_MSG.saturating_add(TAG)).check("ciphertext", ct.len())?;
        let (body, tag) = ct.split_at(ct.len() - TAG);
        let mut out = Zeroizing::new(vec![0u8; body.len()]);
        // SAFETY: key and nonce are valid for 16 bytes (checked above) and only read; `body` is a live slice of
        // `body.len()` bytes (fits u32, checked above), `tag` is exactly 16 bytes, both read only; `out` holds
        // body.len() bytes, all the callee writes; the callee keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::open(
                key.as_bytes().as_ptr(),
                nonce.as_ptr(),
                body.as_ptr(),
                body.len() as u32,
                tag.as_ptr(),
                out.as_mut_ptr(),
            )
        };
        match rc {
            0 => Ok(out),
            1 => {
                out.fill(0);
                Err(Error::AuthenticationFailed)
            }
            _ => {
                out.fill(0);
                Err(Error::Backend("open failed"))
            }
        }
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(A))
}
