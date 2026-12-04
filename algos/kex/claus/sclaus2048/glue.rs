//! Adapter: SUPERCOP `sclaus2048` (Diffie-Hellman modulo a fixed prime, Crypto++ implementation; verbatim C++, symbols
//! renamed) -> nextssl `Kex`. Glue only, no crypto logic. LEGACY parameter size. The seed is the secret exponent
//! material (28 bytes); a peer value outside [2, p - 2] is rejected.

use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};

const SK: usize = 28;
const PK: usize = 256;
const SS: usize = 256;
const SEED: usize = 28;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__sclaus2048__keypair"]
        pub fn keypair(seed: *const u8, seedlen: usize, pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__sclaus2048__agree"]
        pub fn agree(ss: *mut u8, pk: *const u8, sk: *const u8) -> c_int;
    }
}

struct Impl;

impl Kex for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ss: Some(Len::fixed(SS)),
            seed: Some(Len::fixed(SEED)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        let mut pk = vec![0u8; PK];
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        // SAFETY: seed has SEED bytes (checked), pk and sk have the sizes the callee writes; no pointer is kept.
        let rc = unsafe {
            ffi::keypair(
                seed.as_bytes().as_ptr(),
                SEED,
                pk.as_mut_ptr(),
                sk.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("key generation failed"));
        }
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    #[allow(unsafe_code)]
    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::fixed(PK).check("peer pk", peer_pk.len())?;
        let mut ss = Zeroizing::new(vec![0u8; SS]);
        // SAFETY: sk and peer have the checked fixed sizes, ss has the SS bytes written; no pointer is kept.
        let rc = unsafe {
            ffi::agree(
                ss.as_mut_ptr(),
                peer_pk.as_bytes().as_ptr(),
                sk.as_bytes().as_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput("unacceptable peer public key"));
        }
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kex>> {
    Ok(Box::new(Impl))
}
