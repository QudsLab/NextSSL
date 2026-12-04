//! Adapter: NEWDES (Robert Scott; NEWDES2.C by Mark Riordan from the funet archive, verbatim C, symbols renamed `nextssl__newdes_scott_1996__*`) -> nextssl `BlockCipher`.
//! Glue only, no crypto logic. Block 8 bytes, key exactly 15 bytes. Static state (block and key globals): one process-wide lock serialises every call.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey, Zeroizing,
};
use std::sync::Mutex;

const BLOCK_LEN: usize = 8;

/// The upstream keeps its key schedule in file-level statics, so every call (key schedule + one block) runs under this lock.
static LOCK: Mutex<()> = Mutex::new(());

fn key_len() -> Len {
    Len::range(15, 15)
}

fn key_ok(n: usize) -> Result<()> {
    if n == 15 {
        Ok(())
    } else {
        Err(Error::InvalidLength {
            what: "key",
            got: n,
            min: 15,
            max: 15,
        })
    }
}

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulong};
    extern "C" {
        #[link_name = "nextssl__newdes_scott_1996__shim_crypt"]
        pub fn crypt(
            enc: c_int,
            key: *const u8,
            keylen: c_ulong,
            input: *const u8,
            output: *mut u8,
        ) -> c_int;
    }
}

/// A keyed cipher: holds the key (zeroized on drop); the C side re-loads the key per block under `LOCK`.
struct Keyed {
    key: Zeroizing<Vec<u8>>,
}

impl Keyed {
    fn apply(&self, enc: bool, block: &mut [u8]) -> Result<()> {
        Len::fixed(BLOCK_LEN).check("block", block.len())?;
        let mut out = Zeroizing::new(vec![0u8; BLOCK_LEN]);
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: key is valid for its (checked) length and read only; input and output are distinct buffers of exactly one
        // block; the process-wide lock serialises use of the upstream's static state; the callee keeps no pointer.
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
        {
            let kl = 15;
            let kb: Vec<u8> = (0..kl as u8)
                .map(|i| i.wrapping_mul(13).wrapping_add(1))
                .collect();
            let k = c.keyed(&key(&kb)).unwrap();
            let orig: Vec<u8> = (0..BLOCK_LEN as u8).collect();
            let mut b = orig.clone();
            k.encrypt_block(&mut b).unwrap();
            assert_ne!(b, orig);
            k.decrypt_block(&mut b).unwrap();
            assert_eq!(b, orig);
            assert!(k.encrypt_block(&mut [0u8; BLOCK_LEN + 1]).is_err());
        }
        assert!(c.keyed(&key(&[1u8; 14])).is_err());
        assert!(c.keyed(&key(&[1u8; 16])).is_err());
    }

    // Threads only exist natively: wasm32-wasip1 cannot spawn one ("operation not supported"),
    // so there is no parallel use to serialise there.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn parallel_use_is_serialised() {
        let c = std::sync::Arc::new(new(&Params::new()).unwrap());
        let handles: Vec<_> = (0..4u8)
            .map(|t| {
                let c = c.clone();
                std::thread::spawn(move || {
                    let k = c.keyed(&key(&[t + 1; 15])).unwrap();
                    for _ in 0..50 {
                        let mut b = [t; BLOCK_LEN];
                        k.encrypt_block(&mut b).unwrap();
                        k.decrypt_block(&mut b).unwrap();
                        assert_eq!(b, [t; BLOCK_LEN]);
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    }
}
