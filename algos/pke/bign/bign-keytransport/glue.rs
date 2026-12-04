//! Adapter: bee2 bign key transport, level 128 (STB 34.101.45, curve 1.2.112.0.2.0.34.101.45.3.1; verbatim C, symbols renamed `nextssl__bign_keytransport__*`)
//! -> nextssl `Pke`. Glue only, no crypto logic. The label is the 16-byte key header of the standard; the plaintext
//! (the transported key) is 16..=4096 bytes; the token is `plaintext + 16 + 32` bytes.

use nextssl_core::{
    EntropySource, Error, Len, Params, Pke, PrivateKey, PublicKey, Result, Sizes, Zeroizing,
};

const SK: usize = 32;
const PK: usize = 64;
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
        #[link_name = "nextssl__bign_keytransport__shim_keygen"]
        pub fn keygen(rnd: *const u8, rndlen: usize, sk: *mut u8, pk: *mut u8) -> c_int;
        #[link_name = "nextssl__bign_keytransport__shim_wrap"]
        pub fn wrap(
            rnd: *const u8,
            rndlen: usize,
            pk: *const u8,
            key: *const u8,
            len: usize,
            header: *const u8,
            token: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__bign_keytransport__shim_unwrap"]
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

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn stb_34_101_45_table_g5() {
        let c = new(&Params::new()).unwrap();
        let sk = PrivateKey::from_bytes(
            &hex("1f66b5b84b7339674533f0329c74f21834281fed0732429e0c79235fc273e269"),
            Len::fixed(SK),
        )
        .unwrap();
        let pt = c
            .decrypt(&sk, &hex("4856093a0f6c13015fc8e15f1b23a76202d2f4ba6e5ec52b78658477f6486de687afaeea0ef7bc1326a7dce7a10ba10e3f91c0126044b22267bf30bd6f1da29e0647cf39c1d59a56bb0194e0f4f8a2bb"), &hex("e12bdc1ae28257ec703fccf095ee8df1"))
            .unwrap();
        assert_eq!(
            &pt[..],
            &hex("b194bac80a08f53b366d008e584a5de48504fa9d1bb6c7ac252e72c202fdce0d")[..]
        );
    }
}
