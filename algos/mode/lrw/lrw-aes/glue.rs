//! Adapter: libtomcrypt LRW (Liskov-Rivest-Wagner tweakable mode, IEEE P1619 draft; verbatim C, symbols renamed
//! `nextssl__lrw_aes__*`) over AES -> nextssl `BlockMode`. Glue only, no crypto logic. Key = AES key (16, 24 or 32
//! bytes) || the 16-byte tweak key; nonce = the 16-byte big-endian index of the first block; data = whole 16-byte
//! blocks (LRW has no ciphertext stealing). Deprecated by IEEE 1619 in favour of XTS: root API only.

use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};
use std::sync::Once;

const TWEAK_LEN: usize = 16;
const BLOCK_LEN: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulong};
    extern "C" {
        #[link_name = "nextssl__lrw_aes__shim_init"]
        pub fn init() -> c_int;
        #[link_name = "nextssl__lrw_aes__shim_crypt"]
        pub fn crypt(
            enc: c_int,
            key: *const u8,
            keylen: c_int,
            tweak: *const u8,
            iv: *const u8,
            input: *const u8,
            out: *mut u8,
            len: c_ulong,
        ) -> c_int;
    }
}

static INIT: Once = Once::new();
static mut INIT_OK: bool = false;

#[allow(unsafe_code)]
fn ready() -> Result<()> {
    // SAFETY: shim_init only registers the AES descriptor; Once runs it exactly once and INIT_OK is written only
    // inside call_once, before any read (Once gives the happens-before edge).
    INIT.call_once(|| unsafe { INIT_OK = ffi::init() == 0 });
    #[allow(static_mut_refs)]
    // SAFETY: read after call_once completed (see above).
    if unsafe { INIT_OK } {
        Ok(())
    } else {
        Err(Error::Backend(
            "lrw-aes: AES descriptor registration failed",
        ))
    }
}

struct Mode;

impl Mode {
    #[allow(unsafe_code)]
    fn run(
        &self,
        enc: bool,
        key: &SymmetricKey,
        nonce: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        let k = key.as_bytes();
        if ![32, 40, 48].contains(&k.len()) {
            return Err(Error::InvalidLength {
                what: "key (AES key || 16-byte tweak key)",
                got: k.len(),
                min: 32,
                max: 48,
            });
        }
        Len::fixed(BLOCK_LEN).check("nonce (block index)", nonce.len())?;
        if data.is_empty() || data.len() % BLOCK_LEN != 0 {
            return Err(Error::InvalidInput(
                "lrw-aes: data must be a non-zero number of whole 16-byte blocks",
            ));
        }
        // libtomcrypt does not follow the definition (index mod 2^128) when the block index wraps; such input is
        // refused instead of returning a different result.
        let first = u128::from_be_bytes(
            nonce
                .try_into()
                .map_err(|_| Error::Backend("lrw-aes: nonce"))?,
        );
        if first
            .checked_add((data.len() / BLOCK_LEN - 1) as u128)
            .is_none()
        {
            return Err(Error::InvalidInput(
                "lrw-aes: the block index would pass 2^128 - 1",
            ));
        }
        let len = core::ffi::c_ulong::try_from(data.len()).map_err(|_| {
            Error::InvalidInput("lrw-aes: data longer than the upstream's unsigned long")
        })?;
        ready()?;
        let (aes, tweak) = k.split_at(k.len() - TWEAK_LEN);
        // SAFETY: aes is 16/24/32 bytes, tweak and nonce 16 bytes, data and out data.len() bytes (checked above); the
        // callee reads and writes only those and keeps no pointer.
        let rc = unsafe {
            ffi::crypt(
                i32::from(enc),
                aes.as_ptr(),
                aes.len() as i32,
                tweak.as_ptr(),
                nonce.as_ptr(),
                data.as_ptr(),
                out.as_mut_ptr(),
                len,
            )
        };
        if rc != 0 {
            out.fill(0);
            return Err(Error::Backend("lrw-aes: libtomcrypt refused"));
        }
        Ok(())
    }
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(32, 48)),
            nonce: Some(Len::fixed(BLOCK_LEN)),
            block: Some(Len::fixed(BLOCK_LEN)),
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
        let m = new(&Params::new()).unwrap();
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
            assert_eq!(m.encrypt(&key, &iv, &pt).unwrap(), ct, "{}", v["id"]);
            assert_eq!(
                &m.decrypt(&key, &iv, &ct).unwrap()[..],
                &pt[..],
                "{}",
                v["id"]
            );
        }
    }

    #[test]
    fn refuses_bad_input() {
        let m = new(&Params::new()).unwrap();
        let key = SymmetricKey::from_bytes(&[1u8; 32], Len::fixed(32)).unwrap();
        assert!(m.encrypt(&key, &[0; 16], &[0; 17]).is_err());
        assert!(m.encrypt(&key, &[0; 16], &[]).is_err());
        assert!(m.encrypt(&key, &[0; 8], &[0; 16]).is_err());
        assert!(m.encrypt(&key, &[0xff; 16], &[0; 16]).is_ok());
        assert!(m.encrypt(&key, &[0xff; 16], &[0; 32]).is_err());
        let short = SymmetricKey::from_bytes(&[1u8; 16], Len::fixed(16)).unwrap();
        assert!(m.encrypt(&short, &[0; 16], &[0; 16]).is_err());
    }
}
