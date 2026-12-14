//! Adapter: QARMA-64 (sigma2 S-box; Phantom1003/QARMA64 QARMA64.c, verbatim C, symbols renamed `nextssl__qarma64__*`) -> nextssl `BlockCipher`.
//! Glue only, no crypto logic. Block 8 bytes, key exactly 16 bytes (w0 || k0, big endian words).
//! Params: `tweak` (8 bytes, public, absent = all zero), `rounds` (5, 6 or 7, default 5; these are the round counts with published vectors).
//! KATs: see kat/README.md.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey, Zeroizing,
};

const BLOCK_LEN: usize = 8;
const KEY_LEN: usize = 16;
const TWEAK_LEN: usize = 8;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__qarma64__shim_crypt"]
        pub fn crypt(
            enc: c_int,
            key: *const u8,
            keylen: usize,
            tweak: *const u8,
            rounds: c_int,
            input: *const u8,
            output: *mut u8,
        ) -> c_int;
    }
}

/// A keyed cipher: holds key (zeroized on drop), the public tweak and the round count.
struct Keyed {
    key: Zeroizing<Vec<u8>>,
    tweak: [u8; TWEAK_LEN],
    rounds: u32,
}

impl Keyed {
    fn apply(&self, enc: bool, block: &mut [u8]) -> Result<()> {
        Len::fixed(BLOCK_LEN).check("block", block.len())?;
        let mut out = Zeroizing::new(vec![0u8; BLOCK_LEN]);
        // SAFETY: key is valid for its (checked) 16 bytes, tweak for 8, input and output are distinct buffers of exactly
        // one 8-byte block; all are only read (output only written); the callee keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::crypt(
                i32::from(enc),
                self.key.as_ptr(),
                self.key.len(),
                self.tweak.as_ptr(),
                self.rounds as i32,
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

struct Cipher {
    tweak: [u8; TWEAK_LEN],
    rounds: u32,
}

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
            tweak: self.tweak,
            rounds: self.rounds,
        }))
    }
}

/// Registry constructor. Params `tweak` (8 bytes, default zero) and `rounds` (5..=7, default 5).
pub fn new(params: &Params) -> Result<Box<dyn BlockCipher>> {
    let tweak = match params.opt_bytes("tweak")? {
        None => [0u8; TWEAK_LEN],
        Some(t) => <[u8; TWEAK_LEN]>::try_from(t).map_err(|_| Error::ParamOutOfRange("tweak"))?,
    };
    // A `rounds` value of any other type is an error, never silently replaced by the default.
    let rounds = match params.get("rounds") {
        None => 5,
        Some(nextssl_core::Value::U32(r)) => *r,
        Some(_) => return Err(Error::ParamType("rounds")),
    };
    if !(5..=7).contains(&rounds) {
        return Err(Error::ParamOutOfRange("rounds"));
    }
    Ok(Box::new(Cipher { tweak, rounds }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Value;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    fn params(rounds: u32, tweak: &str) -> Params {
        let mut p = Params::new();
        p.set("rounds", Value::U32(rounds));
        p.set("tweak", Value::Bytes(unhex(tweak)));
        p
    }

    #[test]
    fn known_answers() {
        for (r, k, p, ct) in [
            (
                5,
                "84be85ce9804e94bec2802d4e0a488e9",
                "fb623599da6e8127",
                "c003b93999b33765",
            ),
            (
                6,
                "84be85ce9804e94bec2802d4e0a488e9",
                "fb623599da6e8127",
                "270a787275c48d10",
            ),
            (
                7,
                "84be85ce9804e94bec2802d4e0a488e9",
                "fb623599da6e8127",
                "5c06a7501b63b2fd",
            ),
        ] {
            let c = new(&params(r, "477d469dec0b8762")).unwrap();
            let kc = c.keyed(&key(&unhex(k))).unwrap();
            let mut b = unhex(p);
            kc.encrypt_block(&mut b).unwrap();
            assert_eq!(b, unhex(ct));
            kc.decrypt_block(&mut b).unwrap();
            assert_eq!(b, unhex(p));
        }
    }

    #[test]
    fn roundtrip_lengths_and_params() {
        let c = new(&Params::new()).unwrap();
        let k = c.keyed(&key(&[7u8; KEY_LEN])).unwrap();
        let orig: Vec<u8> = (0..BLOCK_LEN as u8).collect();
        let mut b = orig.clone();
        k.encrypt_block(&mut b).unwrap();
        assert_ne!(b, orig);
        k.decrypt_block(&mut b).unwrap();
        assert_eq!(b, orig);
        assert!(k.encrypt_block(&mut [0u8; BLOCK_LEN + 1]).is_err());
        assert!(k.decrypt_block(&mut [0u8; BLOCK_LEN - 1]).is_err());
        for bad in 0..=KEY_LEN + 3 {
            if bad != KEY_LEN {
                assert!(c.keyed(&key(&vec![1u8; bad])).is_err(), "key {bad}");
            }
        }
        for bad in [0u32, 4, 8] {
            assert!(
                new(&params(bad, "0000000000000000")).is_err(),
                "rounds {bad}"
            );
        }
        let mut p = Params::new();
        p.set("tweak", Value::Bytes(vec![0u8; 7]));
        assert!(new(&p).is_err());
        let mut p = Params::new();
        p.set("rounds", Value::U64(6));
        assert!(matches!(new(&p), Err(Error::ParamType("rounds"))));
    }
}
