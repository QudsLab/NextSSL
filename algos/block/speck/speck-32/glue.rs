//! Adapter: speck-32, inmcm Simon_Speck_Ciphers C implementation of Speck32/64 (verbatim C, symbols renamed `nextssl__speck_32__*`) -> nextssl `BlockCipher`.
//! Glue only, no crypto logic. Block 4 bytes, key exactly 8 bytes (anything else is an error). Bytes are passed as the library
//! defines them (little-endian 16 bit words); the schedule is derived per block inside the C shim and wiped there.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey, Zeroizing,
};

const BLOCK_LEN: usize = 4;
const KEY_LEN: usize = 8;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulong};
    extern "C" {
        #[link_name = "nextssl__speck_32__shim_crypt"]
        pub fn crypt(
            enc: c_int,
            key: *const u8,
            keylen: c_ulong,
            input: *const u8,
            output: *mut u8,
        ) -> c_int;
    }
}

/// A keyed cipher: holds the key (zeroized on drop); the C side re-derives the schedule per block.
struct Keyed {
    key: Zeroizing<Vec<u8>>,
}

impl Keyed {
    fn apply(&self, enc: bool, block: &mut [u8]) -> Result<()> {
        Len::fixed(BLOCK_LEN).check("block", block.len())?;
        let mut out = Zeroizing::new([0u8; BLOCK_LEN]);
        // SAFETY: key is valid for its (checked) 8 bytes and read only; input and output are distinct buffers of exactly
        // one block (4 bytes); the callee keeps no pointer.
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
        block.copy_from_slice(&*out);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    /// Vector of the upstream's own C/tests.c (lines 243-254), equal to the Speck32/64 test vector of the designers' paper.
    #[test]
    fn upstream_test_vector() {
        let c = new(&Params::new()).unwrap();
        let k = c.keyed(&key(&unhex("0001080910111819"))).unwrap();
        let mut b = unhex("4c697465");
        k.encrypt_block(&mut b).unwrap();
        assert_eq!(b, unhex("f24268a8"));
        k.decrypt_block(&mut b).unwrap();
        assert_eq!(b, unhex("4c697465"));
    }

    #[test]
    fn roundtrip_and_lengths() {
        let c = new(&Params::new()).unwrap();
        let k = c.keyed(&key(&[7u8; KEY_LEN])).unwrap();
        let orig = [1u8, 2, 3, 4];
        let mut b = orig;
        k.encrypt_block(&mut b).unwrap();
        assert_ne!(b, orig);
        k.decrypt_block(&mut b).unwrap();
        assert_eq!(b, orig);
        assert!(k.encrypt_block(&mut [0u8; BLOCK_LEN + 1]).is_err());
        assert!(k.encrypt_block(&mut [0u8; BLOCK_LEN - 1]).is_err());
        assert!(c.keyed(&key(&[1u8; 7])).is_err());
        assert!(c.keyed(&key(&[1u8; 9])).is_err());
    }
}
