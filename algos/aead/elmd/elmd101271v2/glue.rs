//! Adapter: elmd101271v2 (SUPERCOP crypto_aead) (ref) (verbatim C, symbols renamed `nextssl__elmd101271v2__*`) -> nextssl `AeadNsec`.
//! Generated wiring, no crypto logic. `seal` returns the upstream ciphertext (`pt.len() + tag` bytes, which carries the
//! encrypted secret message number); `open` returns the plaintext and the recovered secret message number.

extern crate nextssl_ossl_min as _;
use nextssl_core::{AeadNsec, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: usize = 16;
const NONCE: usize = 8;
const NSEC: usize = 8;
const TAG: usize = 536;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_ulonglong};
    extern "C" {
        #[link_name = "nextssl__elmd101271v2__crypto_aead_encrypt"]
        pub fn seal(
            c: *mut u8,
            clen: *mut c_ulonglong,
            m: *const u8,
            mlen: c_ulonglong,
            ad: *const u8,
            adlen: c_ulonglong,
            nsec: *const u8,
            npub: *const u8,
            k: *const u8,
        ) -> c_int;
        #[link_name = "nextssl__elmd101271v2__crypto_aead_decrypt"]
        pub fn open(
            m: *mut u8,
            mlen: *mut c_ulonglong,
            nsec: *mut u8,
            c: *const u8,
            clen: c_ulonglong,
            ad: *const u8,
            adlen: c_ulonglong,
            npub: *const u8,
            k: *const u8,
        ) -> c_int;
    }
}

struct A;

impl A {
    fn check(&self, key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
        Len::fixed(KEY).check("key", key.len())?;
        Len::fixed(NONCE).check("nonce", nonce.len())
    }
}

impl AeadNsec for A {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY)),
            nonce: Some(Len::fixed(NONCE)),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    fn nsec_len(&self) -> usize {
        NSEC
    }

    fn seal(
        &self,
        key: &SymmetricKey,
        npub: &[u8],
        nsec: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>> {
        self.check(key, npub)?;
        Len::fixed(NSEC).check("nsec", nsec.len())?;
        let mut out = vec![0u8; pt.len() + TAG + 32];
        let mut clen: core::ffi::c_ulonglong = 0;
        // SAFETY: out has room for plaintext + tag (all the callee writes); every other pointer comes from a live
        // slice whose length is passed alongside or was checked above (key, npub, nsec).
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::seal(
                out.as_mut_ptr(),
                &mut clen,
                pt.as_ptr(),
                pt.len() as core::ffi::c_ulonglong,
                aad.as_ptr(),
                aad.len() as core::ffi::c_ulonglong,
                nsec.as_ptr(),
                npub.as_ptr(),
                key.as_bytes().as_ptr(),
            )
        };
        // This cipher pads: the ciphertext length is not pt.len() + TAG (TAG is the maximum overhead), so the
        // length it reports is checked against that range and used (variable ciphertext length).
        if rc != 0 || (clen as usize) < pt.len() || clen as usize > out.len() {
            return Err(Error::Backend("seal failed"));
        }
        out.truncate(clen as usize);
        Ok(out)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        npub: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)> {
        self.check(key, npub)?;
        Len::range(0, usize::MAX).check("ciphertext", ct.len())?;
        // The reference code may write whole blocks past the plaintext length before it checks the tag.
        let mut out = Zeroizing::new(vec![0u8; ct.len() + NSEC]);
        let mut nsec = Zeroizing::new(vec![0u8; NSEC]);
        let mut mlen: core::ffi::c_ulonglong = 0;
        // SAFETY: out holds ct.len() + NSEC bytes, more than the callee writes (ct.len() - TAG); nsec holds NSEC bytes;
        // the other pointers come from live slices with their lengths; key/npub lengths were checked above.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::open(
                out.as_mut_ptr(),
                &mut mlen,
                nsec.as_mut_ptr(),
                ct.as_ptr(),
                ct.len() as core::ffi::c_ulonglong,
                aad.as_ptr(),
                aad.len() as core::ffi::c_ulonglong,
                npub.as_ptr(),
                key.as_bytes().as_ptr(),
            )
        };
        if rc != 0 || mlen as usize > ct.len() {
            return Err(Error::AuthenticationFailed);
        }
        out.truncate(mlen as usize);
        Ok((out, nsec))
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn AeadNsec>> {
    Ok(Box::new(A))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let a = new(&Params::new()).unwrap();
        let k = SymmetricKey::from_bytes(&[7u8; KEY], Len::fixed(KEY)).unwrap();
        let n = [3u8; NONCE];
        let s = [5u8; NSEC];
        let ct = a.seal(&k, &n, &s, b"aad", b"hello world").unwrap();
        assert!((11..=11 + TAG).contains(&ct.len()));
        let (pt, ns) = a.open(&k, &n, b"aad", &ct).unwrap();
        assert_eq!((&pt[..], &ns[..]), (&b"hello world"[..], &s[..]));
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert_eq!(
            a.open(&k, &n, b"aad", &bad).unwrap_err(),
            Error::AuthenticationFailed
        );
    }
}
