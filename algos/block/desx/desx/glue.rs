//! Adapter: DESX (OpenSSL `DES_xcbc_encrypt` with a zero IV on one block, in nextssl-ossl-min) -> nextssl
//! `BlockCipher`. Key = DES key (8) || input whitening (8) || output whitening (8). Glue only. Legacy: root only.

extern crate nextssl_ossl_min as _;
use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey, Zeroizing,
};

const BLOCK_LEN: usize = 8;

fn key_len() -> Len {
    Len::fixed(24)
}

fn key_ok(n: usize) -> Result<()> {
    if n == 24 {
        Ok(())
    } else {
        Err(Error::InvalidLength {
            what: "key",
            got: n,
            min: 24,
            max: 24,
        })
    }
}

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulong};
    extern "C" {
        #[link_name = "nextssl__desx__shim_crypt"]
        pub fn crypt(
            enc: c_int,
            key: *const u8,
            keylen: c_ulong,
            input: *const u8,
            output: *mut u8,
        ) -> c_int;
    }
}

/// A keyed cipher: holds the key (zeroized on drop); the C side derives the DES schedule per block.
struct Keyed {
    key: Zeroizing<Vec<u8>>,
}

impl Keyed {
    fn apply(&self, enc: bool, block: &mut [u8]) -> Result<()> {
        Len::fixed(BLOCK_LEN).check("block", block.len())?;
        let mut out = Zeroizing::new(vec![0u8; BLOCK_LEN]);
        // SAFETY: key is valid for its (checked) length and read only; input and output are distinct buffers of exactly one
        // block; the callee has no static state and keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::crypt(
                i32::from(enc),
                self.key.as_ptr(),
                self.key.len() as core::ffi::c_ulong,
                block.as_ptr(),
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("block operation failed"));
        }
        block.copy_from_slice(&out);
        Ok(())
    }
}

impl KeyedBlockCipher for Keyed {
    fn block_len(&self) -> usize {
        BLOCK_LEN
    }

    fn encrypt_block(&self, block: &mut [u8]) -> Result<()> {
        self.apply(true, block)
    }

    fn decrypt_block(&self, block: &mut [u8]) -> Result<()> {
        self.apply(false, block)
    }
}

struct Cipher;

impl BlockCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(key_len()),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn keyed(&self, key: &SymmetricKey) -> Result<Box<dyn KeyedBlockCipher>> {
        key_ok(key.len())?;
        Ok(Box::new(Keyed {
            key: Zeroizing::new(key.as_bytes().to_vec()),
        }))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockCipher>> {
    Ok(Box::new(Cipher))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn roundtrip_and_lengths() {
        let c = new(&Params::new()).unwrap();
        let kb: Vec<u8> = (1..=24).collect();
        let k = c.keyed(&key(&kb)).unwrap();
        let mut b = [7u8; BLOCK_LEN];
        k.encrypt_block(&mut b).unwrap();
        assert_ne!(b, [7u8; BLOCK_LEN]);
        k.decrypt_block(&mut b).unwrap();
        assert_eq!(b, [7u8; BLOCK_LEN]);
        assert!(k.encrypt_block(&mut [0u8; BLOCK_LEN + 1]).is_err());
        assert!(c.keyed(&key(&[1u8; 23])).is_err());
        assert!(c.keyed(&key(&[1u8; 25])).is_err());
    }
}
