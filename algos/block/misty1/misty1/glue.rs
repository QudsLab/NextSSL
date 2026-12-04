//! Adapter: MISTY1 (Botan 2.19.5, verbatim amalgamation, namespace renamed) -> nextssl `BlockCipher`.
//! Glue only, no crypto logic. Block 8 bytes, key 16 bytes.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey, Zeroizing,
};

const BLOCK_LEN: usize = 8;
const KEY_LEN: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__misty1__crypt"]
        pub fn crypt(
            enc: c_int,
            key: *const u8,
            keylen: usize,
            input: *const u8,
            output: *mut u8,
        ) -> c_int;
    }
}

/// A keyed cipher: holds the key (zeroized on drop); the C side builds its schedule per block.
struct Keyed {
    key: Zeroizing<Vec<u8>>,
}

impl Keyed {
    fn apply(&self, enc: bool, block: &mut [u8]) -> Result<()> {
        Len::fixed(BLOCK_LEN).check("block", block.len())?;
        let mut out = Zeroizing::new(vec![0u8; BLOCK_LEN]);
        // SAFETY: key is valid for KEY_LEN bytes; input and output are distinct buffers of one block.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::crypt(
                i32::from(enc),
                self.key.as_ptr(),
                self.key.len(),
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
            key: Some(Len::fixed(KEY_LEN)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn keyed(&self, key: &SymmetricKey) -> Result<Box<dyn KeyedBlockCipher>> {
        Len::fixed(KEY_LEN).check("key", key.len())?;
        Ok(Box::new(Keyed {
            key: Zeroizing::new(key.as_bytes().to_vec()),
        }))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn BlockCipher>> {
    Ok(Box::new(Cipher))
}
