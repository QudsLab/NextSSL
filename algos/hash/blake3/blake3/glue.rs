//! Adapter: official `blake3` crate, default (unkeyed) hash mode, 32-byte output. Keyed mode,
//! derive_key and XOF output are separate algorithm ids. Upstream-internal unsafe (SIMD) is the
//! crate's; this glue is safe Rust.

use nextssl_core::{Error, Hash, Params, Result};

const OUT_LEN: usize = 32;

struct Impl;

impl Hash for Impl {
    fn output_len(&self) -> usize {
        OUT_LEN
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != OUT_LEN {
            return Err(Error::BadOutputLen {
                expected: OUT_LEN,
                got: out.len(),
            });
        }
        out.copy_from_slice(hash(data).as_bytes());
        Ok(())
    }
}

/// Inputs from this size on are hashed on all cores (blake3's guideline for `update_rayon`: below about 128 KiB
/// the thread handoff costs more than it saves). The digest is the same either way.
pub const PARALLEL_MIN: usize = 128 << 10;

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn hash(data: &[u8]) -> blake3::Hash {
    if data.len() >= PARALLEL_MIN {
        blake3::Hasher::new().update_rayon(data).finalize()
    } else {
        blake3::hash(data)
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn hash(data: &[u8]) -> blake3::Hash {
    blake3::hash(data)
}

/// Registry constructor. This algorithm takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    /// The multi-core path gives the same digest as blake3's single-thread one-shot hash.
    #[test]
    fn parallel_equals_single_thread() {
        let h = super::new(&nextssl_core::Params::new()).unwrap();
        for len in [
            0usize,
            1,
            1024,
            super::PARALLEL_MIN - 1,
            super::PARALLEL_MIN,
            1 << 20,
            (5 << 20) + 7,
        ] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut out = [0u8; 32];
            h.digest(&data, &mut out).unwrap();
            assert_eq!(&out, blake3::hash(&data).as_bytes(), "len {len}");
        }
    }

    use super::*;

    #[test]
    fn wrong_output_length_is_refused() {
        let h = new(&Params::new()).unwrap();
        let n = h.output_len();
        let mut short = vec![0u8; n - 1];
        assert!(matches!(
            h.digest(b"abc", &mut short),
            Err(Error::BadOutputLen { .. })
        ));
        let mut long = vec![0u8; n + 1];
        assert!(matches!(
            h.digest(b"abc", &mut long),
            Err(Error::BadOutputLen { .. })
        ));
    }
}
