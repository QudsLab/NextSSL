//! Adapter: wolfCrypt SAKKE (RFC 6508 over the RFC 6509 1024-bit parameter set, SHA-256; verbatim C, symbols renamed
//! `nextssl__sakke__*`) -> nextssl `Pke`. Glue only, no crypto logic. The private key is the KMS master key (384 bytes), the public
//! key is Z (256 bytes), the label is the receiver identity, the plaintext is the shared secret value (1..=32 bytes);
//! ciphertext = the encapsulation point (257 bytes) || the masked value. Decryption derives the receiver key of the
//! identity from the master key.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};

const SK: usize = 384;
const PK: usize = 256;
const AUTH: usize = 257;
const SSV_MAX: usize = 32;
const ID_MAX: usize = 128;
const RND: usize = 4096;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__sakke__shim_keygen"]
        pub fn keygen(rnd: *const u8, rndlen: usize, sk: *mut u8, pk: *mut u8) -> c_int;
        #[link_name = "nextssl__sakke__shim_encap"]
        pub fn encap(
            pk: *const u8,
            id: *const u8,
            idlen: usize,
            ssv: *mut u8,
            ssvlen: usize,
            auth: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__sakke__shim_decap"]
        pub fn decap(
            sk: *const u8,
            id: *const u8,
            idlen: usize,
            auth: *const u8,
            ssv: *mut u8,
            ssvlen: usize,
        ) -> c_int;
    }
}

struct Impl;

impl Pke for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ct: Some(Len::range(AUTH + 1, AUTH + SSV_MAX)),
            out: Some(Len::range(1, SSV_MAX)),
            ctx: Some(Len::range(1, ID_MAX)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let mut rnd = Zeroizing::new(vec![0u8; RND]);
        rng.fill(&mut rnd)?;
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        let mut pk = vec![0u8; PK];
        // SAFETY: rnd has RND bytes (passed); sk and pk have the sizes the callee writes; no pointer is kept.
        let rc = unsafe { ffi::keygen(rnd.as_ptr(), RND, sk.as_mut_ptr(), pk.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("sakke key generation failed"));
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
        _rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        Len::fixed(PK).check("pk", pk.len())?;
        Len::range(1, SSV_MAX).check("plaintext", pt.len())?;
        Len::range(1, ID_MAX).check("label (identity)", label.len())?;
        let mut ct = vec![0u8; AUTH + pt.len()];
        ct[AUTH..].copy_from_slice(pt);
        let (auth, ssv) = ct.split_at_mut(AUTH);
        // SAFETY: pk and auth have the fixed sizes, label is read for its length, ssv is read and written for its length.
        let rc = unsafe {
            ffi::encap(
                pk.as_bytes().as_ptr(),
                label.as_ptr(),
                label.len(),
                ssv.as_mut_ptr(),
                ssv.len(),
                auth.as_mut_ptr(),
            )
        };
        if rc != 0 {
            ct.fill(0);
            return Err(Error::InvalidInput("bad public key or identity"));
        }
        Ok(ct)
    }

    #[allow(unsafe_code)]
    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::range(AUTH + 1, AUTH + SSV_MAX).check("ciphertext", ct.len())?;
        Len::range(1, ID_MAX).check("label (identity)", label.len())?;
        let (auth, masked) = ct.split_at(AUTH);
        let mut ssv = Zeroizing::new(masked.to_vec());
        // SAFETY: sk and auth have the fixed sizes, label is read for its length, ssv is read and written for its length.
        let rc = unsafe {
            ffi::decap(
                sk.as_bytes().as_ptr(),
                label.as_ptr(),
                label.len(),
                auth.as_ptr(),
                ssv.as_mut_ptr(),
                ssv.len(),
            )
        };
        if rc != 0 {
            return Err(Error::AuthenticationFailed);
        }
        Ok(ssv)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pke>> {
    Ok(Box::new(Impl))
}
