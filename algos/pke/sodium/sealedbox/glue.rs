//! Adapter: libsodium sealed box (`crypto_box_seal`, anonymous X25519 + XSalsa20-Poly1305; verbatim C, symbols
//! renamed `nextssl__sealedbox__*`) -> nextssl `Pke`. Glue only, no crypto logic. No label; ciphertext = plaintext + 48 bytes.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};

const N: usize = 32;
const OVERHEAD: usize = 48;
const PT_MAX: usize = 1 << 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__sealedbox__shim_keygen"]
        pub fn keygen(rnd: *const u8, rndlen: usize, pk: *mut u8, sk: *mut u8) -> c_int;
        #[link_name = "nextssl__sealedbox__shim_seal"]
        pub fn seal(
            rnd: *const u8,
            rndlen: usize,
            pk: *const u8,
            m: *const u8,
            mlen: usize,
            c: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__sealedbox__shim_open"]
        pub fn open(sk: *const u8, c: *const u8, clen: usize, m: *mut u8) -> c_int;
    }
}

struct Impl;

impl Pke for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(N)),
            sk: Some(Len::fixed(N)),
            ct: Some(Len::range(OVERHEAD, PT_MAX + OVERHEAD)),
            out: Some(Len::range(0, PT_MAX)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    #[allow(unsafe_code)]
    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let mut rnd = Zeroizing::new([0u8; N]);
        rng.fill(&mut rnd[..])?;
        let mut pk = vec![0u8; N];
        let mut sk = Zeroizing::new(vec![0u8; N]);
        // SAFETY: rnd, pk and sk have 32 bytes each; no pointer is kept.
        let rc = unsafe { ffi::keygen(rnd.as_ptr(), N, pk.as_mut_ptr(), sk.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("sealed box key generation failed"));
        }
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(N))?,
            PrivateKey::from_bytes(&sk, Len::fixed(N))?,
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
        Len::fixed(N).check("pk", pk.len())?;
        Len::range(0, PT_MAX).check("plaintext", pt.len())?;
        Len::fixed(0).check("label (unsupported)", label.len())?;
        let mut rnd = Zeroizing::new([0u8; N]);
        rng.fill(&mut rnd[..])?;
        let mut c = vec![0u8; pt.len() + OVERHEAD];
        // SAFETY: rnd and pk have 32 bytes, pt is read for its length and c holds pt.len() + 48 bytes.
        let rc = unsafe {
            ffi::seal(
                rnd.as_ptr(),
                N,
                pk.as_bytes().as_ptr(),
                pt.as_ptr(),
                pt.len(),
                c.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput("unacceptable public key"));
        }
        Ok(c)
    }

    #[allow(unsafe_code)]
    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Len::fixed(N).check("sk", sk.len())?;
        Len::range(OVERHEAD, PT_MAX + OVERHEAD).check("ciphertext", ct.len())?;
        Len::fixed(0).check("label (unsupported)", label.len())?;
        let mut m = Zeroizing::new(vec![0u8; ct.len() - OVERHEAD]);
        // SAFETY: sk has 32 bytes, ct is read for its length and m holds ct.len() - 48 bytes.
        let rc = unsafe {
            ffi::open(
                sk.as_bytes().as_ptr(),
                ct.as_ptr(),
                ct.len(),
                m.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::AuthenticationFailed);
        }
        Ok(m)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Pke>> {
    Ok(Box::new(Impl))
}
