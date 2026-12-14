//! Adapter: libsodium `crypto_kx` (X25519 + BLAKE2b session keys; verbatim C, symbols renamed `nextssl__crypto_kx__*`) ->
//! nextssl `Kex`. Glue only, no crypto logic. The enum parameter `role` ("client", default, or "server") says which
//! side this instance is. The 64-byte shared secret is `client_rx || client_tx` for both roles (the server's
//! transmit and receive keys in that order).

use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};

const N: usize = 32;
const SS: usize = 64;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__crypto_kx__shim_keypair"]
        pub fn keypair(pk: *mut u8, sk: *mut u8, seed: *const u8) -> c_int;
        #[link_name = "nextssl__crypto_kx__shim_agree"]
        pub fn agree(server: c_int, sk: *const u8, peer: *const u8, out: *mut u8) -> c_int;
    }
}

struct Impl {
    server: bool,
}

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
        let mut sk = Zeroizing::new(vec![0u8; N]);
        // SAFETY: every buffer has the 32 bytes the callee reads or writes; no pointer is kept.
        let rc =
            unsafe { ffi::keypair(pk.as_mut_ptr(), sk.as_mut_ptr(), seed.as_bytes().as_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("crypto_kx key generation failed"));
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
        // SAFETY: sk and peer have 32 bytes (checked), out has the 64 bytes written; no pointer is kept.
        let rc = unsafe {
            ffi::agree(
                core::ffi::c_int::from(self.server),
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

/// Registry constructor. Optional enum parameter `role`.
pub fn new(params: &Params) -> Result<Box<dyn Kex>> {
    let server = match params.opt_str("role")? {
        None | Some("client") => false,
        Some("server") => true,
        Some(_) => return Err(Error::ParamOutOfRange("role")),
    };
    Ok(Box::new(Impl { server }))
}
