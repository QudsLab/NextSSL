//! Adapter: Block TEA, the C routine printed in the paper (symbols renamed `nextssl__block_tea__*`) -> nextssl `BlockCipher`.
//! Glue only, no crypto logic. BROKEN (Saarinen, 1998): root API only. Key 16 bytes. Wide block: parameter `block` = block length in
//! bytes, a multiple of 4 from 8 to 1024 (default 16). Words are little-endian.

use core::ffi::c_void;
use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, ParamSpec, ParamType, Params, Result, Sizes,
    SymmetricKey, Value, Zeroizing,
};

const BLOCK_DEF: u32 = 16;

const SPECS: [ParamSpec; 1] = [ParamSpec {
    name: "block",
    ty: ParamType::U32,
    min: 8,
    max: 1024,
    required: false,
    default: Some(BLOCK_DEF as u64),
}];

fn key_len() -> Len {
    Len::fixed(16)
}

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_void};
    extern "C" {
        #[link_name = "nextssl__block_tea__shim_new"]
        pub fn ctx_new(key: *const u8, keylen: c_int, words: c_int) -> *mut c_void;
        #[link_name = "nextssl__block_tea__shim_enc"]
        pub fn ctx_enc(ctx: *const c_void, input: *const u8, output: *mut u8) -> c_int;
        #[link_name = "nextssl__block_tea__shim_dec"]
        pub fn ctx_dec(ctx: *const c_void, input: *const u8, output: *mut u8) -> c_int;
        #[link_name = "nextssl__block_tea__shim_free"]
        pub fn ctx_free(ctx: *mut c_void);
    }
}

/// Owner of one C key schedule. Read-only after construction.
struct Ctx(*mut c_void);

// SAFETY: the pointer is a unique heap allocation owned by this value; after construction the C side only
// reads it (the upstream encrypt/decrypt take a const key schedule), so shared access is data-race free.
#[allow(unsafe_code)]
unsafe impl Send for Ctx {}
#[allow(unsafe_code)]
unsafe impl Sync for Ctx {}

impl Drop for Ctx {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: created by ctx_new, freed exactly once here (the shim wipes it first).
        unsafe { ffi::ctx_free(self.0) }
    }
}

struct Keyed(Ctx, usize);

impl Keyed {
    fn apply(&self, enc: bool, block: &mut [u8]) -> Result<()> {
        Len::fixed(self.1).check("block", block.len())?;
        let mut out = Zeroizing::new(vec![0u8; self.1]);
        // SAFETY: the context is live (owned by self); input and output are distinct slices of exactly
        // one block, which is all the callee reads and writes.
        #[allow(unsafe_code)]
        let rc = unsafe {
            if enc {
                ffi::ctx_enc(self.0 .0, block.as_ptr(), out.as_mut_ptr())
            } else {
                ffi::ctx_dec(self.0 .0, block.as_ptr(), out.as_mut_ptr())
            }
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
        self.1
    }

    fn encrypt_block(&self, block: &mut [u8]) -> Result<()> {
        self.apply(true, block)
    }

    fn decrypt_block(&self, block: &mut [u8]) -> Result<()> {
        self.apply(false, block)
    }
}

struct Cipher {
    block: usize,
}

impl BlockCipher for Cipher {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(key_len()),
            block: Some(Len::fixed(self.block)),
            ..Sizes::NONE
        }
    }

    fn keyed(&self, key: &SymmetricKey) -> Result<Box<dyn KeyedBlockCipher>> {
        key_len().check("key", key.len())?;
        // SAFETY: key is valid for key.len() bytes, checked against the upstream range above; the
        // callee copies what it needs and keeps no pointer to it.
        #[allow(unsafe_code)]
        let p = unsafe {
            ffi::ctx_new(
                key.as_bytes().as_ptr(),
                key.len() as core::ffi::c_int,
                (self.block / 4) as core::ffi::c_int,
            )
        };
        if p.is_null() {
            // The upstream setup rejected the key length or failed to allocate.
            return Err(Error::Backend("key setup failed"));
        }
        Ok(Box::new(Keyed(Ctx(p), self.block)))
    }
}

/// Registry constructor. Optional parameter `block`.
pub fn new(params: &Params) -> Result<Box<dyn BlockCipher>> {
    let v = params.validate(&SPECS)?;
    let block = match v.get("block") {
        Some(Value::U32(b)) => *b as usize,
        _ => return Err(Error::ParamType("block")),
    };
    if block % 4 != 0 {
        return Err(Error::ParamOutOfRange("block"));
    }
    Ok(Box::new(Cipher { block }))
}
