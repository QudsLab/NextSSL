//! Adapter: SM4-XTS, GB/T 17964-2021 tweak convention (OpenSSL `crypto/sm4` + `crypto/modes/xts128gb.c`, in nextssl-ossl-min)
//! -> nextssl `BlockMode`. Key 32 bytes (two SM4 keys), nonce = 16-byte tweak, data >= 16 bytes with ciphertext
//! stealing. Not authenticated. Glue only.

extern crate nextssl_ossl_min as _;
use nextssl_core::ct_eq;
use nextssl_core::{BlockMode, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__sm4_xts_gb__ns_xts"]
        pub fn xts(
            enc: c_int,
            key: *const u8,
            tweak: *const u8,
            data: *mut u8,
            len: usize,
        ) -> c_int;
    }
}

fn run(enc: bool, key: &[u8], tweak: &[u8], buf: &mut [u8]) -> Result<()> {
    // SAFETY: key is 32 bytes and tweak 16 bytes (checked by the caller); buf is valid for buf.len() >= 16 bytes and
    // is transformed in place, which the upstream XTS code supports; the callee keeps no pointer.
    #[allow(unsafe_code)]
    let rc = unsafe {
        ffi::xts(
            i32::from(enc),
            key.as_ptr(),
            tweak.as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    if rc != 0 {
        return Err(Error::Backend("sm4-xts failed"));
    }
    Ok(())
}

const KEY_MIN: usize = 32;
const KEY_MAX: usize = 32;
const NONCE_MIN: usize = 16;
const NONCE_MAX: usize = 16;
const BLOCK_LEN: usize = 16;

/// Key lengths accepted (anything else is `InvalidLength`).
fn key_ok(len: usize) -> bool {
    len == 32
}

struct Mode {}

impl Mode {
    fn check(&self, key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
        if !key_ok(key.len()) {
            return Err(Error::InvalidLength {
                what: "key",
                got: key.len(),
                min: KEY_MIN,
                max: KEY_MAX,
            });
        }
        Len::range(NONCE_MIN, NONCE_MAX).check("nonce", nonce.len())
    }
}

impl BlockMode for Mode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(32)),
            nonce: Some(Len::fixed(16)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.check(key, nonce)?;
        let (k1, k2) = key.as_bytes().split_at(KEY_MIN / 2);
        if ct_eq(k1, k2) {
            return Err(Error::InvalidInput("xts: the two key halves must differ"));
        }
        if pt.len() < BLOCK_LEN {
            return Err(Error::InvalidLength {
                what: "data",
                got: pt.len(),
                min: BLOCK_LEN,
                max: usize::MAX,
            });
        }
        let mut buf = pt.to_vec();
        run(true, key.as_bytes(), nonce, &mut buf)?;
        Ok(buf)
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.check(key, nonce)?;
        let (k1, k2) = key.as_bytes().split_at(KEY_MIN / 2);
        if ct_eq(k1, k2) {
            return Err(Error::InvalidInput("xts: the two key halves must differ"));
        }
        if ct.len() < BLOCK_LEN {
            return Err(Error::InvalidLength {
                what: "data",
                got: ct.len(),
                min: BLOCK_LEN,
                max: usize::MAX,
            });
        }
        let mut buf = Zeroizing::new(ct.to_vec());
        run(false, key.as_bytes(), nonce, &mut buf)?;
        Ok(buf)
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn BlockMode>> {
    Ok(Box::new(Mode {}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_lengths() {
        let m = new(&Params::new()).unwrap();
        let kb: Vec<u8> = (0..32).collect();
        let k = SymmetricKey::from_bytes(&kb, Len::fixed(32)).unwrap();
        for n in [16usize, 17, 31, 32, 100] {
            let pt = vec![0x5au8; n];
            let ct = m.encrypt(&k, &[1u8; 16], &pt).unwrap();
            assert_eq!(ct.len(), n);
            assert_ne!(ct, pt);
            assert_eq!(&m.decrypt(&k, &[1u8; 16], &ct).unwrap()[..], &pt[..]);
        }
        assert!(m.encrypt(&k, &[1u8; 16], &[0u8; 15]).is_err());
        assert!(m.encrypt(&k, &[1u8; 15], &[0u8; 16]).is_err());
    }
}
