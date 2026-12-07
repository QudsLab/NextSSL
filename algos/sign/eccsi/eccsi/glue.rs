//! Adapter: wolfCrypt ECCSI (RFC 6507, P-256, SHA-256; verbatim C, symbols renamed `nextssl__eccsi__*`) -> nextssl `Sign`.
//! Glue only, no crypto logic. The private key is the KMS master secret (96 bytes: KSAK and KPAK), the public key is
//! KPAK (64 bytes), the context is the signer identity; each signature issues a user key (SSK, PVT) for that identity
//! and signs with it. Signature = r || s || PVT (129 bytes).

use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

const SK: usize = 96;
const PK: usize = 64;
const SIG: usize = 129;
const ID_MAX: usize = 255;
const RND: usize = 4096;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__eccsi__shim_keygen"]
        pub fn keygen(rnd: *const u8, rndlen: usize, sk: *mut u8, pk: *mut u8) -> c_int;
        #[link_name = "nextssl__eccsi__shim_sign"]
        pub fn sign(
            rnd: *const u8,
            rndlen: usize,
            sk: *const u8,
            id: *const u8,
            idlen: usize,
            msg: *const u8,
            msglen: usize,
            sig: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__eccsi__shim_verify"]
        pub fn verify(
            pk: *const u8,
            id: *const u8,
            idlen: usize,
            msg: *const u8,
            msglen: usize,
            sig: *const u8,
        ) -> c_int;
    }
}

fn message(msg: &[u8]) -> Result<()> {
    u32::try_from(msg.len())
        .map(|_| ())
        .map_err(|_| Error::InvalidInput("message too long"))
}

struct Impl;

impl Sign for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            sig: Some(Len::fixed(SIG)),
            ctx: Some(Len::range(0, ID_MAX)),
            // no seed-defined key generation (algo.toml `seed = 0`, as keygen_from_seed below)
            seed: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    /// The upstream draws its key material from a byte stream; there is no seed-defined key generation.
    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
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
            return Err(Error::Backend("eccsi key generation failed"));
        }
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    #[allow(unsafe_code)]
    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::range(0, ID_MAX).check("context (identity)", ctx.len())?;
        message(msg)?;
        let mut rnd = Zeroizing::new(vec![0u8; RND]);
        rng.fill(&mut rnd)?;
        let mut sig = vec![0u8; SIG];
        // SAFETY: rnd has RND bytes, sk SK bytes (checked), ctx and msg are read for their lengths, sig has the SIG
        // bytes written; no pointer is kept.
        let rc = unsafe {
            ffi::sign(
                rnd.as_ptr(),
                RND,
                sk.as_bytes().as_ptr(),
                ctx.as_ptr(),
                ctx.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput("bad private key"));
        }
        Signature::from_vec(sig, Len::fixed(SIG))
    }

    #[allow(unsafe_code)]
    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        Len::fixed(PK).check("pk", pk.len())?;
        Len::range(0, ID_MAX).check("context (identity)", ctx.len())?;
        Len::fixed(SIG).check("signature", sig.len())?;
        message(msg)?;
        // SAFETY: pk and sig have the checked fixed sizes; ctx and msg are read for their lengths.
        let rc = unsafe {
            ffi::verify(
                pk.as_bytes().as_ptr(),
                ctx.as_ptr(),
                ctx.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_bytes().as_ptr(),
            )
        };
        match rc {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(Error::InvalidInput("bad public key")),
        }
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(Impl))
}
