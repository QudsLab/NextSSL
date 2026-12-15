//! Adapter: libsodium BLAKE2b (crypto_generichash/blake2b/ref: `blake2b` with the SSSE3 / SSE4.1 / AVX2 compression
//! function libsodium's CPU probe picks; symbols renamed `nextssl__blake2b_512_sodium__*`) -> nextssl `Hash`. Same
//! algorithm, parameters and encoding as `blake2b-512` (RFC 7693): 64-byte output, optional 0..=64 byte key. All
//! lengths are checked here before the C call.

use nextssl_core::{Error, Hash, Params, Result, Zeroizing};

const OUT_LEN: usize = 64;
const KEY_MAX: usize = 64;

#[allow(unsafe_code)]
mod ffi {
    use core::ffi::c_int;

    extern "C" {
        #[link_name = "nextssl__blake2b_512_sodium__nextssl_b2b_setup"]
        fn b2b_setup();
        #[link_name = "nextssl__blake2b_512_sodium__nextssl_b2b"]
        fn b2b(out: *mut u8, inp: *const u8, inlen: usize, key: *const u8, keylen: usize) -> c_int;
        #[cfg(all(test, target_arch = "x86_64"))]
        #[link_name = "nextssl__blake2b_512_sodium__nextssl_b2b_level"]
        fn b2b_level() -> c_int;
    }

    /// libsodium's CPU probe and choice of compression function, once.
    fn setup() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        // SAFETY: no arguments; writes libsodium's CPU feature record and compression-function pointer (renamed,
        // private to this crate). Once makes those writes happen before any hash reads them.
        ONCE.call_once(|| unsafe { b2b_setup() });
    }

    /// Precondition (checked by the caller): `key.len() <= 64`.
    pub(super) fn blake2b(out: &mut [u8; super::OUT_LEN], data: &[u8], key: &[u8]) -> bool {
        setup();
        // SAFETY: out has 64 writable bytes; data and key are valid for their lengths (non-null even when empty);
        // keylen <= 64 so libsodium's misuse checks cannot fire. The C side keeps no pointer and wipes its state.
        unsafe {
            b2b(
                out.as_mut_ptr(),
                data.as_ptr(),
                data.len(),
                key.as_ptr(),
                key.len(),
            ) == 0
        }
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    pub(super) fn level() -> i32 {
        setup();
        // SAFETY: no arguments; reads the CPU feature record filled by setup().
        unsafe { b2b_level() }
    }
}

struct Blake2b512 {
    key: Zeroizing<Vec<u8>>,
}

impl Hash for Blake2b512 {
    fn output_len(&self) -> usize {
        OUT_LEN
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        let got = out.len();
        let out: &mut [u8; OUT_LEN] = out.try_into().map_err(|_| Error::BadOutputLen {
            expected: OUT_LEN,
            got,
        })?;
        nextssl_core::check_len("key", self.key.len(), 0, KEY_MAX)?;
        if ffi::blake2b(out, data, &self.key) {
            Ok(())
        } else {
            Err(Error::Backend("blake2b failed"))
        }
    }
}

/// Registry constructor. Optional parameter `key` (0..=64 bytes) selects keyed mode.
pub fn new(params: &Params) -> Result<Box<dyn Hash>> {
    let key = params.opt_bytes("key")?.unwrap_or(&[]);
    nextssl_core::check_len("key", key.len(), 0, KEY_MAX)?;
    Ok(Box::new(Blake2b512 {
        key: Zeroizing::new(key.to_vec()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Value;
    use serde_json::Value as J;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rejects_bad_lengths() {
        let h = new(&Params::new()).unwrap();
        let mut short = [0u8; 63];
        assert!(matches!(
            h.digest(b"", &mut short),
            Err(Error::BadOutputLen { .. })
        ));
        let mut long = [0u8; 65];
        assert!(matches!(
            h.digest(b"", &mut long),
            Err(Error::BadOutputLen { .. })
        ));
        let p = Params::new().with("key", Value::Bytes(vec![0; 65]));
        assert!(matches!(new(&p), Err(Error::InvalidLength { .. })));
    }

    /// Every vector of both KAT files (keyed and unkeyed).
    #[test]
    fn kat_files() {
        let mut n = 0;
        for file in ["blake2b-kat.json", "blake2b-unkeyed.json"] {
            let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("kat")
                .join(file);
            let doc: J = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(doc["algorithm"], "blake2b-512-sodium");
            for v in doc["vectors"].as_array().unwrap() {
                let mut p = Params::new();
                if let Some(k) = v["params"]["key_hex"].as_str() {
                    p.set("key", Value::Bytes(unhex(k)));
                }
                let h = new(&p).unwrap();
                let msg = unhex(v["msg_hex"].as_str().unwrap());
                let want = unhex(v["out_hex"].as_str().unwrap());
                let mut out = [0u8; OUT_LEN];
                h.digest(&msg, &mut out).unwrap();
                assert_eq!(&out[..], &want[..], "{file} {}", v["id"]);
                n += 1;
            }
        }
        assert_eq!(n, 9, "KAT count");
    }

    /// The CPU probe found what Rust's feature detection finds (so the SIMD path is really used where it exists).
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn simd_path_is_picked() {
        let want = if std::arch::is_x86_feature_detected!("avx2") {
            3
        } else if std::arch::is_x86_feature_detected!("sse4.1") {
            2
        } else if std::arch::is_x86_feature_detected!("ssse3") {
            1
        } else {
            0
        };
        assert_eq!(ffi::level(), want);
    }

    /// Same digest as the blake2b-512 crate (BLAKE2 reference C) for lengths around the 128-byte block, keyed and
    /// unkeyed, from aligned and unaligned addresses.
    #[test]
    fn equals_blake2b_512_crate() {
        let data: Vec<u8> = (0..70_002u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
            .collect();
        for klen in [0usize, 1, 32, 63, 64] {
            let p = if klen == 0 {
                Params::new()
            } else {
                Params::new().with("key", Value::Bytes(data[500..500 + klen].to_vec()))
            };
            let fast = new(&p).unwrap();
            let reference = nextssl_algo_blake2b_512::new(&p).unwrap();
            for len in [
                0usize, 1, 127, 128, 129, 255, 256, 257, 1000, 65_536, 70_000,
            ] {
                for off in [0usize, 1] {
                    let m = &data[off..off + len];
                    let mut want = [0u8; OUT_LEN];
                    reference.digest(m, &mut want).unwrap();
                    let mut got = [0u8; OUT_LEN];
                    fast.digest(m, &mut got).unwrap();
                    assert_eq!(got, want, "key {klen} len {len} off {off}");
                }
            }
        }
    }
}
