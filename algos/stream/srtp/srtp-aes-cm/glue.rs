//! Adapter: libsrtp AES-ICM (SRTP AES Counter Mode; verbatim C with libsrtp's AES, symbols renamed
//! `nextssl__srtp_aes_cm__*`) -> nextssl `StreamCipher`. Glue only, no crypto logic. RFC 3711 4.1.1 (AES-128) and
//! RFC 6188 (AES-256): key = the session encryption key (16 or 32 bytes) || the 14-byte session salt; nonce = the
//! 16-byte IV before the salt is applied, (SSRC * 2^64) XOR (packet index * 2^16) in SRTP. The 16-bit block counter
//! must not wrap: data longer than (65535 - the IV's last two bytes) blocks is refused.

use nextssl_core::{Error, Len, Params, Result, Sizes, StreamCipher, SymmetricKey, Zeroizing};

const KEY_128: usize = 30;
const KEY_256: usize = 46;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__srtp_aes_cm__shim_apply"]
        pub fn apply(
            key: *const u8,
            keylen: usize,
            iv: *const u8,
            input: *const u8,
            out: *mut u8,
            len: usize,
        ) -> c_int;
    }
}

struct Cm;

impl StreamCipher for Cm {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(KEY_128, KEY_256)),
            nonce: Some(Len::fixed(16)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        if key.len() != KEY_128 && key.len() != KEY_256 {
            return Err(Error::InvalidLength {
                what: "key (16 or 32 bytes || 14-byte salt)",
                got: key.len(),
                min: KEY_128,
                max: KEY_256,
            });
        }
        Len::fixed(16).check("nonce (SRTP IV)", nonce.len())?;
        if data.is_empty() {
            return Ok(());
        }
        let start = usize::from(u16::from_be_bytes([nonce[14], nonce[15]]));
        if data.len().div_ceil(16) > 0xffff - start {
            return Err(Error::InvalidInput(
                "srtp-aes-cm: the 16-bit block counter would wrap",
            ));
        }
        let mut out = Zeroizing::new(vec![0u8; data.len()]);
        // SAFETY: key is 30 or 46 bytes, nonce 16, data and out data.len() bytes (checked above); the callee keeps no
        // pointer.
        let rc = unsafe {
            ffi::apply(
                key.as_bytes().as_ptr(),
                key.len(),
                nonce.as_ptr(),
                data.as_ptr(),
                out.as_mut_ptr(),
                data.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("srtp-aes-cm: libsrtp refused"));
        }
        data.copy_from_slice(&out);
        Ok(())
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StreamCipher>> {
    Ok(Box::new(Cm))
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
        assert!(vectors.len() >= 5);
        for v in vectors {
            let kb = unhex(v["key_hex"].as_str().unwrap());
            let key = SymmetricKey::from_bytes(&kb, Len::fixed(kb.len())).unwrap();
            let (iv, pt, ct) = (
                unhex(v["nonce_hex"].as_str().unwrap()),
                unhex(v["pt_hex"].as_str().unwrap()),
                unhex(v["ct_hex"].as_str().unwrap()),
            );
            let mut d = pt.clone();
            c.apply_keystream(&key, &iv, &mut d).unwrap();
            assert_eq!(d, ct, "{}", v["id"]);
            c.apply_keystream(&key, &iv, &mut d).unwrap();
            assert_eq!(d, pt, "{}", v["id"]);
        }
    }

    #[test]
    fn refuses_bad_input() {
        let c = new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[1u8; 30], Len::fixed(30)).unwrap();
        let mut d = [0u8; 32];
        let mut iv = [0u8; 16];
        iv[14] = 0xff;
        iv[15] = 0xfe;
        assert!(c.apply_keystream(&k, &iv, &mut d).is_err());
        assert_eq!(d, [0u8; 32]);
        assert!(c.apply_keystream(&k, &iv, &mut d[..16]).is_ok());
        let k38 = SymmetricKey::from_bytes(&[1u8; 38], Len::fixed(38)).unwrap();
        assert!(c.apply_keystream(&k38, &[0; 16], &mut d).is_err());
    }
}
