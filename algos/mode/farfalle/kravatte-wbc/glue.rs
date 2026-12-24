//! Adapter: Kravatte-WBC (XKCP wide block cipher on the Kravatte (Farfalle on Keccak-p[1600, 6 rounds]) deck function; verbatim C, symbols renamed `nextssl__kravatte_wbc__*`) ->
//! nextssl `BlockMode`. Glue only, no crypto logic. Key 16..=199 bytes; nonce = the tweak W, 0..=64 bytes;
//! data 1..=2^28 bytes, enciphered as one block (ciphertext length = plaintext length).

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: (usize, usize) = (16, 199);
const TWEAK_MAX: usize = 64;
const DATA_MAX: usize = 1 << 28;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__kravatte_wbc__shim_wbc"]
        pub fn wbc(
            enc: c_int,
            key: *const u8,
            keylen: usize,
            w: *const u8,
            wlen: usize,
            input: *const u8,
            out: *mut u8,
            len: usize,
        ) -> c_int;
        #[cfg(all(test, not(target_family = "wasm")))]
        #[link_name = "nextssl__kravatte_wbc__shim_selftest"]
        pub fn selftest() -> c_int;
    }
}

struct Mode;

impl Mode {
    #[allow(unsafe_code)]
    fn run(
        &self,
        enc: bool,
        key: &SymmetricKey,
        w: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        Len::range(KEY.0, KEY.1).check("key", key.len())?;
        Len::range(0, TWEAK_MAX).check("nonce (tweak)", w.len())?;
        Len::range(1, DATA_MAX).check("data", data.len())?;
        // SAFETY: key, tweak, data and out are valid for the lengths passed (checked above, out = data length);
        // the callee keeps no pointer.
        let rc = unsafe {
            ffi::wbc(
                i32::from(enc),
                key.as_bytes().as_ptr(),
                key.len(),
                w.as_ptr(),
                w.len(),
                data.as_ptr(),
                out.as_mut_ptr(),
                data.len(),
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("kravatte-wbc: XKCP refused"));
        }
        Ok(())
    }
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY.0, KEY.1)),
            nonce: Some(Len::range(0, TWEAK_MAX)),
            block: Some(Len::fixed(1)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; pt.len()];
        self.run(true, key, nonce, pt, &mut out)?;
        Ok(out)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(vec![0u8; ct.len()]);
        self.run(false, key, nonce, ct, &mut out)?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode))
}

#[cfg(test)]
mod round_trip {
    use super::*;

    #[test]
    fn round_trip_and_refusals() {
        let m = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[7u8; 32], Len::fixed(32)).unwrap();
        for n in [1usize, 15, 16, 17, 200, 1000] {
            let pt: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let ct = m.encrypt(&key, b"tweak", &pt).unwrap();
            assert_eq!(ct.len(), n);
            assert_eq!(&m.decrypt(&key, b"tweak", &ct).unwrap()[..], &pt[..]);
            if n > 1 {
                assert_ne!(m.encrypt(&key, b"tweal", &pt).unwrap(), ct);
            }
        }
        assert!(m.encrypt(&key, &[0; 65], b"x").is_err());
        assert!(m.encrypt(&key, b"", b"").is_err());
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod xkcp_unit_test {
    #[test]
    #[allow(unsafe_code)]
    fn xkcp_checksum() {
        // SAFETY: no arguments; the harness uses its own buffers (it exits the process on a mismatch).
        assert_eq!(unsafe { super::ffi::selftest() }, 0);
    }
}
