//! Adapter: Crypto++ ECIES<ECP, SHA256> (verbatim Crypto++, namespace renamed) -> nextssl `Pke`.
//! ECIES over P-256 as implemented by Crypto++ (DHAES mode, SHA-256): not wire compatible with other ECIES profiles.
//! Generated wiring, no crypto logic. UNTESTED (not yet compiled). Keys: Crypto++ DER (PKCS#8 private key,
//! X.509 SubjectPublicKeyInfo public key), lengths are ranges. Keygen seed = 48 bytes; each randomized operation draws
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
        #[link_name = "nextssl__ecies_p256_sha256_cryptopp__keygen"]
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
        #[link_name = "nextssl__ecies_p256_sha256_cryptopp__encrypt"]
        pub fn encrypt(
            pk: *const u8,
            pklen: usize,
            pt: *const u8,
            ptlen: usize,
            ent: *const u8,
            entlen: usize,
            ct: *mut u8,
            ctcap: usize,
            ctlen: *mut usize,
        ) -> c_int;
        #[link_name = "nextssl__ecies_p256_sha256_cryptopp__decrypt"]
        pub fn decrypt(
            sk: *const u8,
            sklen: usize,
            ct: *const u8,
            ctlen: usize,
            pt: *mut u8,
            ptcap: usize,
            ptlen: *mut usize,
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

const CT_MAX: usize = 1 << 24;

struct Impl;

impl Pke for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::range(1, KEY_MAX)),
            sk: Some(Len::range(1, KEY_MAX)),
            ct: Some(Len::range(1, CT_MAX)),
            out: Some(Len::range(0, MSG_MAX)),
            ctx: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let mut seed = Zeroizing::new(vec![0u8; SEED]);
        rng.fill(&mut seed)?;
        keygen_seed(&seed)
    }

    #[allow(unsafe_code)]
    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        Len::range(1, KEY_MAX).check("pk", pk.len())?;
        Len::fixed(0).check("label (unsupported)", label.len())?;
        Len::range(0, MSG_MAX).check("plaintext", pt.len())?;
        let mut ent = Zeroizing::new(vec![0u8; 48]);
        rng.fill(&mut ent)?;
        let mut ct = vec![0u8; (pt.len() + 8192).min(CT_MAX)];
        let mut n = 0usize;
        // SAFETY: as in keygen_seed.
        let rc = unsafe {
            ffi::encrypt(
                pk.as_bytes().as_ptr(),
                pk.len(),
                pt.as_ptr(),
                pt.len(),
                ent.as_ptr(),
                ent.len(),
                ct.as_mut_ptr(),
                ct.len(),
                &mut n,
            )
        };
        if rc != 0 || n == 0 || n > ct.len() {
            return Err(Error::InvalidInput("plaintext too long or bad public key"));
        }
        ct.truncate(n);
        Ok(ct)
    }

    #[allow(unsafe_code)]
    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Len::range(1, KEY_MAX).check("sk", sk.len())?;
        Len::fixed(0).check("label (unsupported)", label.len())?;
        Len::range(1, CT_MAX).check("ciphertext", ct.len())?;
        let mut pt = Zeroizing::new(vec![0u8; ct.len() + 64]);
        let mut n = 0usize;
        // SAFETY: as in keygen_seed.
        let rc = unsafe {
            ffi::decrypt(
                sk.as_bytes().as_ptr(),
                sk.len(),
                ct.as_ptr(),
                ct.len(),
                pt.as_mut_ptr(),
                pt.len(),
                &mut n,
            )
        };
        if rc != 0 || n > pt.len() {
            return Err(Error::AuthenticationFailed);
        }
        pt.truncate(n);
        Ok(pt)
    }
}

/// Registry constructor (no parameters).
pub fn new(_params: &Params) -> Result<Box<dyn Pke>> {
    Ok(Box::new(Impl))
}
