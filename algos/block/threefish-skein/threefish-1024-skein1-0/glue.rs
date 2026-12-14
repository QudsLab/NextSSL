//! Adapter: Threefish-1024 of Skein 1.1 package submitted to SHA-3 round 1 (Oct 2008): first published Threefish (rotation set 1, C240 = 0x5555555555555555), the official package's `skein_block.c` (verbatim C, symbols renamed
//! `nextssl__threefish_1024_skein1_0__*`) -> nextssl `BlockCipher`. Glue only, no crypto logic. Block 128 bytes, key 128 bytes, optional
//! param `tweak` (16 bytes, little-endian words; absent = all-zero). ENCRYPT ONLY: the package contains no Threefish
//! decryption, so `decrypt_block` returns `Error::Unsupported` (it is never emulated). Not the Skein 1.3 Threefish.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey, Zeroizing,
};

const BLOCK_LEN: usize = 128;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__threefish_1024_skein1_0__ns_encrypt"]
        pub fn encrypt(
            key: *const u8,
            tweak: *const u8,
            input: *const u8,
            output: *mut u8,
        ) -> c_int;
    }
}

struct Cipher {
    tweak: [u8; 16],
}

/// Key and tweak held for many blocks (the key is zeroized on drop).
struct Keyed {
    key: Zeroizing<Vec<u8>>,
    tweak: [u8; 16],
}

impl KeyedBlockCipher for Keyed {
    fn block_len(&self) -> usize {
        BLOCK_LEN
    }

    fn encrypt_block(&self, block: &mut [u8]) -> Result<()> {
        Len::fixed(BLOCK_LEN).check("block", block.len())?;
        let mut out = Zeroizing::new(vec![0u8; BLOCK_LEN]);
        // SAFETY: the key is BLOCK_LEN bytes (checked in `keyed`), the tweak 16 bytes, input and output are distinct
        // buffers of BLOCK_LEN bytes; the C code has no global mutable state and keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::encrypt(
                self.key.as_ptr(),
                self.tweak.as_ptr(),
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

    fn decrypt_block(&self, block: &mut [u8]) -> Result<()> {
        Len::fixed(BLOCK_LEN).check("block", block.len())?;
        Err(Error::Unsupported)
    }
}

impl BlockCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(BLOCK_LEN)),
            block: Some(Len::fixed(BLOCK_LEN)),
            ..Sizes::NONE
        }
    }

    fn keyed(&self, key: &SymmetricKey) -> Result<Box<dyn KeyedBlockCipher>> {
        Len::fixed(BLOCK_LEN).check("key", key.len())?;
        Ok(Box::new(Keyed {
            key: Zeroizing::new(key.as_bytes().to_vec()),
            tweak: self.tweak,
        }))
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn BlockCipher>> {
    let tweak = match params.opt_bytes("tweak")? {
        None => [0u8; 16],
        Some(t) => <[u8; 16]>::try_from(t).map_err(|_| Error::ParamOutOfRange("tweak"))?,
    };
    Ok(Box::new(Cipher { tweak }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn lengths_and_encrypt_only() {
        let c = new(&Params::new()).unwrap();
        let k = c.keyed(&key(&[1u8; BLOCK_LEN])).unwrap();
        let mut b = [0u8; BLOCK_LEN];
        k.encrypt_block(&mut b).unwrap();
        assert_ne!(b, [0u8; BLOCK_LEN]);
        assert!(matches!(k.decrypt_block(&mut b), Err(Error::Unsupported)));
        assert!(k.encrypt_block(&mut [0u8; BLOCK_LEN + 1]).is_err());
        assert!(c.keyed(&key(&[1u8; BLOCK_LEN - 1])).is_err());
        assert!(c.keyed(&key(&[1u8; BLOCK_LEN + 1])).is_err());
    }
}
