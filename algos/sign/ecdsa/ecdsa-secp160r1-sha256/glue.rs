//! Adapter: Crypto++ ECDSA over secp160r1 (secp160r1) with SHA-256 (verbatim Crypto++, namespace renamed) -> nextssl `Sign`.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). pk = uncompressed point, sk = private scalar
//! (big endian, order length), sig = r || s (fixed length). Keygen seed = 48 bytes; each signature draws 48 bytes of
//! caller entropy for Crypto++'s HMAC_DRBG nonce source. No context strings.

use core::ffi::c_int;
use nextssl_core::{
    EntropySource, Error, Len, Params, PrivateKey, PublicKey, Result, Seed, Sign, Signature, Sizes,
    Zeroizing,
};

const FIELD: usize = 20;
const ORDER: usize = 21;
const PK: usize = 1 + 2 * FIELD;
const SK: usize = ORDER;
const SIG: usize = 2 * ORDER;
const SEED: usize = 48;
const MSG_MAX: usize = 1 << 30;

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__ecdsa_secp160r1_sha256__keygen"]
        fn keygen(
            seed: *const u8,
            seedlen: usize,
            sk: *mut u8,
            sklen: usize,
            pk: *mut u8,
            pklen: usize,
        ) -> c_int;
        #[link_name = "nextssl__ecdsa_secp160r1_sha256__sign"]
        #[allow(clippy::too_many_arguments)]
        fn sign(
            sk: *const u8,
            sklen: usize,
            msg: *const u8,
            msglen: usize,
            ent: *const u8,
            entlen: usize,
            sig: *mut u8,
            siglen: usize,
        ) -> c_int;
        #[link_name = "nextssl__ecdsa_secp160r1_sha256__verify"]
        fn verify(
            pk: *const u8,
            pklen: usize,
            msg: *const u8,
            msglen: usize,
            sig: *const u8,
            siglen: usize,
        ) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn run_keygen(seed: &[u8], sk: &mut [u8], pk: &mut [u8]) -> bool {
        // SAFETY: every pointer comes from a valid slice used only for its length; the callee keeps no pointer and
        // catches every C++ exception.
        unsafe {
            keygen(
                seed.as_ptr(),
                seed.len(),
                sk.as_mut_ptr(),
                sk.len(),
                pk.as_mut_ptr(),
                pk.len(),
            ) == 0
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn run_sign(sk: &[u8], msg: &[u8], ent: &[u8], sig: &mut [u8]) -> bool {
        // SAFETY: as above.
        unsafe {
            sign(
                sk.as_ptr(),
                sk.len(),
                msg.as_ptr(),
                msg.len(),
                ent.as_ptr(),
                ent.len(),
                sig.as_mut_ptr(),
                sig.len(),
            ) == 0
        }
    }

    /// 1 = valid, 0 = invalid signature, -1 = malformed key or error.
    #[allow(unsafe_code)]
    pub(super) fn run_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> c_int {
        // SAFETY: as above.
        unsafe {
            verify(
                pk.as_ptr(),
                pk.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                sig.len(),
            )
        }
    }
}

struct Ecdsa;

impl Sign for Ecdsa {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            sig: Some(Len::fixed(SIG)),
            seed: Some(Len::fixed(SEED)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        let mut pk = vec![0u8; PK];
        if !ffi::run_keygen(seed.as_bytes(), &mut sk, &mut pk) {
            return Err(Error::Backend("crypto++ ecdsa keygen"));
        }
        Ok((
            PublicKey::from_vec(pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::fixed(0).check("ctx (unsupported)", ctx.len())?;
        Len::range(0, MSG_MAX).check("msg", msg.len())?;
        let mut ent = Zeroizing::new(vec![0u8; 48]);
        rng.fill(&mut ent)?;
        let mut sig = vec![0u8; SIG];
        if !ffi::run_sign(sk.as_bytes(), msg, &ent, &mut sig) {
            return Err(Error::Backend("crypto++ ecdsa sign"));
        }
        Signature::from_vec(sig, Len::fixed(SIG))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool> {
        Len::fixed(PK).check("pk", pk.len())?;
        Len::fixed(SIG).check("sig", sig.len())?;
        Len::fixed(0).check("ctx (unsupported)", ctx.len())?;
        Len::range(0, MSG_MAX).check("msg", msg.len())?;
        match ffi::run_verify(pk.as_bytes(), msg, sig.as_bytes()) {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(Error::InvalidInput("ecdsa: malformed public key")),
        }
    }
}

/// Registry constructor (no parameters).
pub fn new(_params: &Params) -> Result<Box<dyn Sign>> {
    Ok(Box::new(Ecdsa))
}
