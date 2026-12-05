//! Adapter: IDEA NXT 128 (FOX, Junod-Vaudenay; ogay/idea_nxt, verbatim C, symbols renamed `nextssl__idea_nxt_128__*`) -> nextssl `BlockCipher`.
//! Glue only, no crypto logic. Block 16 bytes, key lengths in bytes: 8, 16, 24, 32 (any other length is an error).
//! KATs: see kat/README.md.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey, Zeroizing,
};
use std::sync::Mutex;

const BLOCK_LEN: usize = 16;
const KEY_LENS: &[usize] = &[8, 16, 24, 32];
const KEY_MIN: usize = 8;
const KEY_MAX: usize = 32;

/// The upstream keeps shared state (tables built on first use, or a key schedule in statics), so every call runs under this lock.
static LOCK: Mutex<()> = Mutex::new(());

fn key_ok(n: usize) -> Result<()> {
    if KEY_LENS.contains(&n) {
        Ok(())
    } else {
        Err(Error::InvalidLength {
            what: "key",
            got: n,
            min: KEY_MIN,
            max: KEY_MAX,
        })
    }
}

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__idea_nxt_128__shim_crypt"]
        pub fn crypt(
            enc: c_int,
            key: *const u8,
            keylen: usize,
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
        let mut out = Zeroizing::new(vec![0u8; BLOCK_LEN]);
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: key is valid for its (checked) length and read only; input and output are distinct buffers of exactly one
        // block; the callee keeps no pointer.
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
            key: Some(Len::range(KEY_MIN, KEY_MAX)),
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

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn known_answers() {
        let c = new(&Params::new()).unwrap();
        // ogay/idea_nxt test_vectors.c @8c3248f: NXT128 with 64/128/192/256-bit prefixes of its key
        for (k, p, ct) in [
            (
                "0011223344556677",
                "0123456789abcdeffedcba9876543210",
                "1eecbc7deb66e7dae1a7876d90c0b239",
            ),
            (
                "00112233445566778899aabbccddeeff",
                "0123456789abcdeffedcba9876543210",
                "849e0f0682f50cd588ae073006a10bee",
            ),
            (
                "00112233445566778899aabbccddeeffffeeddccbbaa9988",
                "0123456789abcdeffedcba9876543210",
                "5934214ecba2d5fd58c261b28261b1bc",
            ),
            (
                "00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100",
                "0123456789abcdeffedcba9876543210",
                "45ccb1030f67b768247f530266bc4996",
            ),
        ] {
            let kc = c.keyed(&key(&unhex(k))).unwrap();
            let mut b = unhex(p);
            kc.encrypt_block(&mut b).unwrap();
            assert_eq!(b, unhex(ct));
            kc.decrypt_block(&mut b).unwrap();
            assert_eq!(b, unhex(p));
        }
    }

    #[test]
    fn roundtrip_and_lengths() {
        let c = new(&Params::new()).unwrap();
        for &kl in KEY_LENS {
            let kb: Vec<u8> = (0..kl)
                .map(|i| (i as u8).wrapping_mul(13).wrapping_add(1))
                .collect();
            let k = c.keyed(&key(&kb)).unwrap();
            let orig: Vec<u8> = (0..BLOCK_LEN as u8).collect();
            let mut b = orig.clone();
            k.encrypt_block(&mut b).unwrap();
            assert_ne!(b, orig);
            k.decrypt_block(&mut b).unwrap();
            assert_eq!(b, orig);
            assert!(k.encrypt_block(&mut [0u8; BLOCK_LEN + 1]).is_err());
            assert!(k.decrypt_block(&mut [0u8; BLOCK_LEN - 1]).is_err());
        }
        for bad in 0..=KEY_MAX + 3 {
            if !KEY_LENS.contains(&bad) {
                assert!(c.keyed(&key(&vec![1u8; bad])).is_err(), "key {bad}");
            }
        }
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
                    let k = c.keyed(&key(&[t + 1; KEY_MIN])).unwrap();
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
