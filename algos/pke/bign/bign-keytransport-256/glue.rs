//! Adapter: bee2 bign key transport, level 256 (STB 34.101.45, curve 1.2.112.0.2.0.34.101.45.3.3; verbatim C, symbols renamed `nextssl__bign_keytransport_256__*`)
//! -> nextssl `Pke`. Glue only, no crypto logic. The label is the 16-byte key header of the standard; the plaintext
//! (the transported key) is 16..=4096 bytes; the token is `plaintext + 16 + 64` bytes.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};

const SK: usize = 64;
const PK: usize = 128;
const HEADER: usize = 16;
const PT_MIN: usize = 16;
const PT_MAX: usize = 4096;
const OVERHEAD: usize = HEADER + SK;
/// Octets for the rejection sampling of one scalar (64 draws).
const RND: usize = 64 * SK;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__bign_keytransport_256__shim_keygen"]
        pub fn keygen(rnd: *const u8, rndlen: usize, sk: *mut u8, pk: *mut u8) -> c_int;
        #[link_name = "nextssl__bign_keytransport_256__shim_wrap"]
        pub fn wrap(
            rnd: *const u8,
            rndlen: usize,
            pk: *const u8,
            key: *const u8,
            len: usize,
            header: *const u8,
            token: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__bign_keytransport_256__shim_unwrap"]
        pub fn unwrap(
            sk: *const u8,
            token: *const u8,
            len: usize,
            header: *const u8,
            key: *mut u8,
        ) -> c_int;
    }
}

struct Impl;

impl Pke for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ct: Some(Len::range(PT_MIN + OVERHEAD, PT_MAX + OVERHEAD)),
            out: Some(Len::range(PT_MIN, PT_MAX)),
            ctx: Some(Len::fixed(HEADER)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let mut rnd = Zeroizing::new(vec![0u8; RND]);
        rng.fill(&mut rnd)?;
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        let mut pk = vec![0u8; PK];
        // SAFETY: rnd has RND bytes (passed), sk has SK and pk PK bytes, what the callee writes; no pointer is kept.
        let rc = unsafe { ffi::keygen(rnd.as_ptr(), RND, sk.as_mut_ptr(), pk.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("bign key generation failed"));
        }
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    #[allow(unsafe_code)]
    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        Len::fixed(PK).check("pk", pk.len())?;
        Len::range(PT_MIN, PT_MAX).check("plaintext", pt.len())?;
        Len::fixed(HEADER).check("label (key header)", label.len())?;
        let mut rnd = Zeroizing::new(vec![0u8; RND]);
        rng.fill(&mut rnd)?;
        let mut token = vec![0u8; pt.len() + OVERHEAD];
        // SAFETY: rnd has RND bytes, pk PK bytes and label HEADER bytes (checked); token holds pt.len() + OVERHEAD
        // bytes, the token length of the standard; the callee keeps no pointer.
        let rc = unsafe {
            ffi::wrap(
                rnd.as_ptr(),
                RND,
                pk.as_bytes().as_ptr(),
                pt.as_ptr(),
                pt.len(),
                label.as_ptr(),
                token.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput("bad public key"));
        }
        Ok(token)
    }

    #[allow(unsafe_code)]
    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::range(PT_MIN + OVERHEAD, PT_MAX + OVERHEAD).check("ciphertext", ct.len())?;
        Len::fixed(HEADER).check("label (key header)", label.len())?;
        let mut pt = Zeroizing::new(vec![0u8; ct.len() - OVERHEAD]);
        // SAFETY: sk has SK bytes and label HEADER bytes (checked); ct is read for its length; pt holds
        // ct.len() - OVERHEAD bytes, what the callee writes; no pointer is kept.
        let rc = unsafe {
            ffi::unwrap(
                sk.as_bytes().as_ptr(),
                ct.as_ptr(),
                ct.len(),
                label.as_ptr(),
                pt.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::AuthenticationFailed);
        }
        Ok(pt)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pke>> {
    Ok(Box::new(Impl))
}
