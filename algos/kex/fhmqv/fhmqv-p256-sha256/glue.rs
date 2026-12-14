//! Adapter: FHMQV over secp256r1 with SHA-256 (Crypto++, verbatim C++, namespace renamed) -> nextssl `Kex`. Glue only, no crypto logic.
//! Two-key agreement: `sk` is the static private key followed by the ephemeral one, `pk` the static public key
//! followed by the ephemeral one; a new pair must be made for every exchange.

use core::ffi::c_int;
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};

const SEED: usize = 48;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;

    extern "C" {
        #[link_name = "nextssl__fhmqv_p256_sha256__sizes"]
        pub fn sizes(out: *mut usize, role: c_int) -> c_int;
        #[link_name = "nextssl__fhmqv_p256_sha256__keygen"]
        pub fn keygen(
            role: c_int,
            seed: *const u8,
            seedlen: usize,
            sk: *mut u8,
            sklen: usize,
            pk: *mut u8,
            pklen: usize,
        ) -> c_int;
        #[link_name = "nextssl__fhmqv_p256_sha256__agree"]
        pub fn agree(
            role: c_int,
            sk: *const u8,
            sklen: usize,
            peer: *const u8,
            peerlen: usize,
            ss: *mut u8,
            sslen: usize,
        ) -> c_int;
    }
}

struct Impl {
    role: c_int,
    sk: usize,
    pk: usize,
    ss: usize,
}

impl Kex for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(self.pk)),
            sk: Some(Len::fixed(self.sk)),
            ss: Some(Len::fixed(self.ss)),
            seed: Some(Len::fixed(SEED)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        let mut sk = Zeroizing::new(vec![0u8; self.sk]);
        let mut pk = vec![0u8; self.pk];
        // SAFETY: every pointer is valid for the length passed with it; the callee checks the lengths and keeps none.
        let rc = unsafe {
            ffi::keygen(
                self.role,
                seed.as_bytes().as_ptr(),
                SEED,
                sk.as_mut_ptr(),
                sk.len(),
                pk.as_mut_ptr(),
                pk.len(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("crypto++ key generation"));
        }
        Ok((
            PublicKey::from_vec(pk, Len::fixed(self.pk))?,
            PrivateKey::from_bytes(&sk, Len::fixed(self.sk))?,
        ))
    }

    #[allow(unsafe_code)]
    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        Len::fixed(self.sk).check("sk", sk.len())?;
        Len::fixed(self.pk).check("peer pk", peer_pk.len())?;
        let mut ss = Zeroizing::new(vec![0u8; self.ss]);
        // SAFETY: as in key generation.
        let rc = unsafe {
            ffi::agree(
                self.role,
                sk.as_bytes().as_ptr(),
                sk.len(),
                peer_pk.as_bytes().as_ptr(),
                peer_pk.len(),
                ss.as_mut_ptr(),
                ss.len(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput("key agreement refused the keys"));
        }
        SharedSecret::from_bytes(&ss, Len::fixed(self.ss))
    }
}

/// Registry constructor. Optional parameter `role` ("client" or "server", default "client").
pub fn new(params: &Params) -> Result<Box<dyn Kex>> {
    let role: c_int = match params.opt_str("role")?.unwrap_or("client") {
        "client" => 0,
        "server" => 1,
        _ => return Err(Error::ParamOutOfRange("role")),
    };
    let mut n = [0usize; 3];
    // SAFETY: n has room for the three lengths the callee writes.
    #[allow(unsafe_code)]
    let rc = unsafe { ffi::sizes(n.as_mut_ptr(), role) };
    if rc != 0 {
        return Err(Error::Backend("crypto++ parameters"));
    }
    Ok(Box::new(Impl {
        role,
        sk: n[0],
        pk: n[1],
        ss: n[2],
    }))
}
