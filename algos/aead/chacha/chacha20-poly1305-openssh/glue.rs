//! Adapter: openssh-portable `chachapoly_crypt` (chacha20-poly1305@openssh.com, PROTOCOL.chacha20poly1305; verbatim C,
//! symbols renamed `nextssl__chacha20_poly1305_openssh__*`) -> nextssl `Aead`. Glue only, no crypto logic.
//! Key 64 bytes = K_2 (payload and Poly1305 key) || K_1 (packet length), the order of the SSH key derivation output.
//! Nonce = the packet sequence number, 4 bytes big-endian. The plaintext is the SSH packet: its first 4 bytes (the
//! packet length) are encrypted with K_1, the rest with K_2; the tag covers both. No separate associated data:
//! a non-empty `aad` is an error.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY_LEN: usize = 64;
const NONCE_LEN: usize = 4;
const TAG_LEN: usize = 16;
const LEN_FIELD: usize = 4;
/// The upstream takes `u_int` lengths; SSH packets are far smaller (RFC 4253 6.1: at least 35000 bytes supported).
const PT_MAX: usize = 1 << 30;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_uint};
    extern "C" {
        #[link_name = "nextssl__chacha20_poly1305_openssh__shim_seal"]
        pub fn seal(
            out: *mut u8,
            key: *const u8,
            seqnr: c_uint,
            pt: *const u8,
            ptlen: c_uint,
        ) -> c_int;
        #[link_name = "nextssl__chacha20_poly1305_openssh__shim_open"]
        pub fn open(
            out: *mut u8,
            key: *const u8,
            seqnr: c_uint,
            ct: *const u8,
            ctlen: c_uint,
        ) -> c_int;
    }
}

fn check(key: &SymmetricKey, nonce: &[u8], aad: &[u8]) -> Result<u32> {
    Len::fixed(KEY_LEN).check("key", key.len())?;
    Len::fixed(NONCE_LEN).check("nonce (sequence number)", nonce.len())?;
    if !aad.is_empty() {
        return Err(Error::InvalidInput(
            "chacha20-poly1305-openssh: no associated data (the packet length is the first 4 plaintext bytes)",
        ));
    }
    Ok(u32::from_be_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]))
}

struct Impl;

impl Aead for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            nonce: Some(Len::fixed(NONCE_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let seq = check(key, nonce, aad)?;
        Len::range(LEN_FIELD, PT_MAX).check("plaintext (packet length || payload)", pt.len())?;
        let mut out = vec![0u8; pt.len() + TAG_LEN];
        // SAFETY: key is 64 bytes, pt is pt.len() bytes (>= 4, < 2^30, checked), out holds pt.len() + 16 bytes,
        // all the callee writes; it keeps no pointer.
        let rc = unsafe {
            ffi::seal(
                out.as_mut_ptr(),
                key.as_bytes().as_ptr(),
                seq,
                pt.as_ptr(),
                pt.len() as u32,
            )
        };
        if rc != 0 {
            return Err(Error::Backend("chachapoly_crypt (seal) failed"));
        }
        Ok(out)
    }

    #[allow(unsafe_code)]
    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let seq = check(key, nonce, aad)?;
        Len::range(LEN_FIELD + TAG_LEN, PT_MAX + TAG_LEN).check("ciphertext", ct.len())?;
        let mut out = Zeroizing::new(vec![0u8; ct.len() - TAG_LEN]);
        // SAFETY: key is 64 bytes, ct is ct.len() bytes (>= 20, checked), out holds ct.len() - 16 bytes, all the
        // callee writes (only after the tag verified); it keeps no pointer.
        let rc = unsafe {
            ffi::open(
                out.as_mut_ptr(),
                key.as_bytes().as_ptr(),
                seq,
                ct.as_ptr(),
                ct.len() as u32,
            )
        };
        match rc {
            0 => Ok(out),
            // `out` is wiped on drop; the upstream checks the tag before it decrypts anything.
            -2 => Err(Error::AuthenticationFailed),
            _ => Err(Error::Backend("chachapoly_crypt (open) failed")),
        }
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(Impl))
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
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 4);
        for v in vectors {
            let key = SymmetricKey::from_bytes(
                &unhex(v["key_hex"].as_str().unwrap()),
                Len::fixed(KEY_LEN),
            )
            .unwrap();
            let (nonce, pt, ct) = (
                unhex(v["nonce_hex"].as_str().unwrap()),
                unhex(v["pt_hex"].as_str().unwrap()),
                unhex(v["ct_hex"].as_str().unwrap()),
            );
            assert_eq!(c.seal(&key, &nonce, &[], &pt).unwrap(), ct, "{}", v["id"]);
            assert_eq!(
                &c.open(&key, &nonce, &[], &ct).unwrap()[..],
                &pt[..],
                "{}",
                v["id"]
            );
            let mut bad = ct.clone();
            bad[0] ^= 1;
            assert_eq!(
                c.open(&key, &nonce, &[], &bad).unwrap_err(),
                Error::AuthenticationFailed
            );
        }
    }

    #[test]
    fn refuses_bad_input() {
        let c = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[5u8; KEY_LEN], Len::fixed(KEY_LEN)).unwrap();
        assert!(c.seal(&key, &[0; 4], b"x", b"abcdef").is_err());
        assert!(c.seal(&key, &[0; 4], &[], b"abc").is_err());
        assert!(c.seal(&key, &[0; 8], &[], b"abcdef").is_err());
        assert!(c.open(&key, &[0; 4], &[], &[0u8; 19]).is_err());
    }
}
