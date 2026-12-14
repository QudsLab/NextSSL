//! Adapter: BLAKE2X-S (BLAKE2 reference C, verbatim, symbols renamed `nextssl__blake2xs__*`) -> nextssl `Xof`.
//! Generated wiring, no crypto logic. Calls the upstream one-shot `blake2xs(out, outlen, in, inlen, key, keylen)` directly.
//! Optional param `key` (0..=32 bytes). The output length is part of the BLAKE2X parameter block: the output for
//! length n is NOT a prefix of the output for length n + 1; `out.len()` (1..=65535) selects the instance.

use core::ffi::{c_int, c_void};
use nextssl_core::{Error, Len, Params, Result, Xof, Zeroizing};

const KEY_MAX: usize = 32;
const OUT_MAX: usize = 65535;

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__blake2xs__blake2xs"]
        fn blake2x(
            out: *mut c_void,
            outlen: usize,
            input: *const c_void,
            inlen: usize,
            key: *const c_void,
            keylen: usize,
        ) -> c_int;
    }

    /// Preconditions (checked by the caller): `1 <= out.len() <= OUT_MAX`, `key.len() <= KEY_MAX`.
    #[allow(unsafe_code)]
    pub(super) fn oneshot(out: &mut [u8], data: &[u8], key: &[u8]) -> bool {
        // SAFETY: `out`, `data` and `key` are valid slices for the lengths passed; the callee writes exactly
        // `outlen` (= out.len()) bytes to `out` and reads `inlen` / `keylen` bytes from the others. Zero-length
        // slices give non-null aligned pointers, which upstream accepts when the length is 0.
        let rc = unsafe {
            blake2x(
                out.as_mut_ptr().cast(),
                out.len(),
                data.as_ptr().cast(),
                data.len(),
                key.as_ptr().cast(),
                key.len(),
            )
        };
        rc == 0
    }
}

struct Impl {
    key: Zeroizing<Vec<u8>>,
}

impl Xof for Impl {
    fn squeeze(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, OUT_MAX).check("out", out.len())?;
        Len::range(0, KEY_MAX).check("key", self.key.len())?;
        if ffi::oneshot(out, data, &self.key) {
            Ok(())
        } else {
            Err(Error::Backend("blake2xs failed"))
        }
    }
}

/// Registry constructor. Optional parameter `key` (0..=32 bytes) selects keyed mode.
pub fn new(params: &Params) -> Result<Box<dyn Xof>> {
    let key = params.opt_bytes("key")?.unwrap_or(&[]);
    Len::range(0, KEY_MAX).check("key", key.len())?;
    Ok(Box::new(Impl {
        key: Zeroizing::new(key.to_vec()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_checked_and_length_dependent() {
        let x = new(&Params::new()).unwrap();
        let mut a = [0u8; 32];
        let mut b = [0u8; 33];
        x.squeeze(b"abc", &mut a).unwrap();
        x.squeeze(b"abc", &mut b).unwrap();
        assert_ne!(
            a[..],
            b[..32],
            "BLAKE2X output depends on the requested length"
        );
        assert!(x.squeeze(b"abc", &mut []).is_err());
        let mut p = Params::new();
        p.set("key", nextssl_core::Value::Bytes(vec![1u8; KEY_MAX + 1]));
        assert!(new(&p).is_err());
    }
}
