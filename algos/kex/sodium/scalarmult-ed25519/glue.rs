//! Adapter: libsodium `crypto_scalarmult_ed25519` (Diffie-Hellman on the Ed25519 group, clamped scalar; verbatim C,
//! symbols renamed `nextssl__scalarmult_ed25519__*`) -> nextssl `Kex`. Glue only, no crypto logic. The seed is the secret scalar (clamped by
//! libsodium); the shared secret is the raw encoded point: feed it to a KDF.

use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};

const N: usize = 32;
const SS: usize = 32;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__scalarmult_ed25519__shim_base"]
        pub fn base(pk: *mut u8, sk: *const u8) -> c_int;
        #[link_name = "nextssl__scalarmult_ed25519__shim_agree"]
        pub fn agree(sk: *const u8, peer: *const u8, out: *mut u8) -> c_int;
    }
}

struct Impl;

impl Kex for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(N)),
            sk: Some(Len::fixed(N)),
            ss: Some(Len::fixed(SS)),
            seed: Some(Len::fixed(N)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(N).check("seed", seed.len())?;
        let mut pk = vec![0u8; N];
        let sk = Zeroizing::new(seed.as_bytes().to_vec());
        // SAFETY: both buffers have 32 bytes; no pointer is kept.
        let rc = unsafe { ffi::base(pk.as_mut_ptr(), sk.as_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("unacceptable secret scalar"));
        }
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(N))?,
            PrivateKey::from_bytes(&sk, Len::fixed(N))?,
        ))
    }

    #[allow(unsafe_code)]
    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        Len::fixed(N).check("sk", sk.len())?;
        Len::fixed(N).check("peer pk", peer_pk.len())?;
        let mut out = Zeroizing::new(vec![0u8; SS]);
        // SAFETY: sk and peer have 32 bytes (checked), out has the 32 bytes written; no pointer is kept.
        let rc = unsafe {
            ffi::agree(
                sk.as_bytes().as_ptr(),
                peer_pk.as_bytes().as_ptr(),
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput("unacceptable peer public key"));
        }
        SharedSecret::from_bytes(&out, Len::fixed(SS))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kex>> {
    Ok(Box::new(Impl))
}
