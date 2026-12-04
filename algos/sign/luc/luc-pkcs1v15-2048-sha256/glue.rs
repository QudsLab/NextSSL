//! Adapter: Crypto++ LUCSS<PKCS1v15, SHA256> (verbatim Crypto++, namespace renamed) -> nextssl `Sign`.
//! LUC signature (Lucas-sequence trapdoor), 2048-bit modulus, PKCS #1 v1.5 encoding with SHA-256.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Keys: the LUC DER sequences of Crypto++
//! LUCFunction / InvertibleLUCFunction DEREncode (LUC keys have no PKCS#8/SPKI form), lengths are ranges. Keygen seed = 48 bytes; each randomized operation draws
//! 48 bytes of caller entropy for Crypto++'s HMAC_DRBG. Generating a prime-field group from the seed is slow.

use core::ffi::c_int;
use nextssl_core::*;

const KEY_MAX: usize = 16384;
const SEED: usize = 48;
const MSG_MAX: usize = 1 << 24;

#[allow(clippy::too_many_arguments)]
mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__luc_pkcs1v15_2048_sha256__keygen"]
        pub fn keygen(
            seed: *const u8,
            seedlen: usize,
            sk: *mut u8,
            skcap: usize,
            sklen: *mut usize,
            pk: *mut u8,
            pkcap: usize,
            pklen: *mut usize,
        ) -> c_int;
        #[link_name = "nextssl__luc_pkcs1v15_2048_sha256__sign"]
        pub fn sign(
            sk: *const u8,
            sklen: usize,
            msg: *const u8,
            msglen: usize,
            ent: *const u8,
            entlen: usize,
            sig: *mut u8,
            sigcap: usize,
            siglen: *mut usize,
        ) -> c_int;
        #[link_name = "nextssl__luc_pkcs1v15_2048_sha256__verify"]
        pub fn verify(
            pk: *const u8,
            pklen: usize,
            msg: *const u8,
            msglen: usize,
            sig: *const u8,
            siglen: usize,
        ) -> c_int;
    }
}

#[allow(unsafe_code)]
fn keygen_seed(seed: &[u8]) -> Result<(PublicKey, PrivateKey)> {
    let mut sk = Zeroizing::new(vec![0u8; KEY_MAX]);
    let mut pk = vec![0u8; KEY_MAX];
    let (mut skl, mut pkl) = (0usize, 0usize);
    // SAFETY: buffers are valid for their capacities, which are passed alongside; the callee writes at most that many
    // bytes, reports the used lengths, keeps no pointer and catches every C++ exception.
    let rc = unsafe {
        ffi::keygen(
            seed.as_ptr(),
            seed.len(),
            sk.as_mut_ptr(),
            sk.len(),
            &mut skl,
            pk.as_mut_ptr(),
            pk.len(),
            &mut pkl,
        )
    };
    if rc != 0 || skl == 0 || pkl == 0 || skl > KEY_MAX || pkl > KEY_MAX {
        return Err(Error::Backend("crypto++ keygen"));
    }
    pk.truncate(pkl);
    Ok((
        PublicKey::from_vec(pk, Len::range(1, KEY_MAX))?,
        PrivateKey::from_bytes(&sk[..skl], Len::range(1, KEY_MAX))?,
    ))
}

const SIG_MAX: usize = 4096;

#[allow(unsafe_code)]
fn sign_raw(sk: &[u8], msg: &[u8], ent: &[u8]) -> Result<Vec<u8>> {
    let mut sig = vec![0u8; SIG_MAX];
    let mut n = 0usize;
    // SAFETY: as in keygen_seed.
    let rc = unsafe {
        ffi::sign(
            sk.as_ptr(),
            sk.len(),
            msg.as_ptr(),
            msg.len(),
            ent.as_ptr(),
            ent.len(),
            sig.as_mut_ptr(),
            sig.len(),
            &mut n,
        )
    };
    if rc != 0 || n == 0 || n > SIG_MAX {
        return Err(Error::Backend("crypto++ sign"));
    }
    sig.truncate(n);
    Ok(sig)
}

#[allow(unsafe_code)]
fn verify_raw(pk: &[u8], msg: &[u8], sig: &[u8]) -> c_int {
    // SAFETY: as in keygen_seed (read-only buffers).
    unsafe {
        ffi::verify(
            pk.as_ptr(),
            pk.len(),
            msg.as_ptr(),
            msg.len(),
            sig.as_ptr(),
            sig.len(),
        )
    }
}

struct Impl;

impl Sign for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::range(1, KEY_MAX)),
            sk: Some(Len::range(1, KEY_MAX)),
            sig: Some(Len::range(1, SIG_MAX)),
            seed: Some(Len::fixed(SEED)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        keygen_seed(seed.as_bytes())
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        Len::range(1, KEY_MAX).check("sk", sk.len())?;
        Len::fixed(0).check("ctx (unsupported)", ctx.len())?;
        Len::range(0, MSG_MAX).check("msg", msg.len())?;
        let mut ent = Zeroizing::new(vec![0u8; 48]);
        rng.fill(&mut ent)?;
        let sig = sign_raw(sk.as_bytes(), msg, &ent)?;
        Signature::from_vec(sig, Len::range(1, SIG_MAX))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        Len::range(1, KEY_MAX).check("pk", pk.len())?;
        Len::range(1, SIG_MAX).check("sig", sig.len())?;
        Len::fixed(0).check("ctx (unsupported)", ctx.len())?;
        Len::range(0, MSG_MAX).check("msg", msg.len())?;
        match verify_raw(pk.as_bytes(), msg, sig.as_bytes()) {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(Error::InvalidInput("malformed public key")),
        }
    }
}

/// Registry constructor (no parameters).
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(Impl))
}
