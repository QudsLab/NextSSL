//! Adapter: gdavidbutler/MerkleLamportSignature (verbatim C, symbols renamed `nextssl__merkle_tree_signature__*`) ->
//! nextssl `StatefulSign`. SHA-256, 2^4 = 16 one-time keys. Glue only, no crypto logic.
//! sk = used-key counter (4 bytes, little endian) followed by the random one-time key material. `sign` hands the advanced
//! state to `persist` before the signature is returned; a persist error discards the signature.

extern crate nextssl_ossl_min as _;
use nextssl_core::{
    EntropySource, Error, Len, Params, PublicKey, Result, Signature, Sizes, StatefulKey,
    StatefulSign, Zeroizing,
};

const PK: usize = 32;
/// Bytes of one-time key material (`mlsPrSz` for SHA-256 and 16 signings).
const PRIV: usize = 262_144;
const SK: usize = 4 + PRIV;
const MAX: u64 = 16;
const SIG_CAP: usize = 65536;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_uint};

    extern "C" {
        #[link_name = "nextssl__merkle_tree_signature__priv_len"]
        pub fn priv_len() -> usize;
        #[link_name = "nextssl__merkle_tree_signature__sig_len"]
        pub fn sig_len() -> usize;
        #[link_name = "nextssl__merkle_tree_signature__public"]
        pub fn public(priv_: *mut u8, pk: *mut u8) -> c_int;
        #[link_name = "nextssl__merkle_tree_signature__sign"]
        pub fn sign(priv_: *mut u8, n: c_uint, msg: *const u8, mlen: usize, sig: *mut u8) -> c_int;
        #[link_name = "nextssl__merkle_tree_signature__verify"]
        pub fn verify(
            pk: *const u8,
            msg: *const u8,
            mlen: usize,
            sig: *const u8,
            len: c_uint,
        ) -> c_int;
    }
}

/// The signature length of the fixed parameter set.
#[allow(unsafe_code)]
fn sig_len() -> Result<usize> {
    // SAFETY: no arguments; computes sizes from the fixed parameters.
    let (p, s) = unsafe { (ffi::priv_len(), ffi::sig_len()) };
    if p != PRIV || s == 0 || s > SIG_CAP {
        return Err(Error::Backend("unexpected upstream sizes"));
    }
    Ok(s)
}

/// Used one-time keys of a state; an error for a malformed state.
fn used(key: &StatefulKey) -> Result<u32> {
    Len::fixed(SK).check("sk", key.len())?;
    let n = u32::from_le_bytes(key.as_bytes()[..4].try_into().expect("4 bytes"));
    if u64::from(n) > MAX {
        return Err(Error::InvalidInput("malformed key state"));
    }
    Ok(n)
}

struct Alg;

impl StatefulSign for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            sig: Some(Len::range(1, SIG_CAP)),
            seed: Some(Len::fixed(0)),
            ..Sizes::NONE
        }
    }

    fn max_signatures(&self) -> u64 {
        MAX
    }

    fn remaining(&self, key: &StatefulKey) -> Result<u64> {
        Ok(MAX - u64::from(used(key)?))
    }

    #[allow(unsafe_code)]
    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, StatefulKey)> {
        sig_len()?;
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        rng.fill(&mut sk[4..])?;
        let mut pk = [0u8; PK];
        // SAFETY: sk[4..] holds PRIV bytes (checked against the upstream's size above); pk holds 32 bytes.
        let rc = unsafe { ffi::public(sk[4..].as_mut_ptr(), pk.as_mut_ptr()) };
        if rc != 0 {
            return Err(Error::Backend("key generation failed"));
        }
        Ok((
            PublicKey::from_bytes(&pk, Len::fixed(PK))?,
            StatefulKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    #[allow(unsafe_code)]
    fn sign(
        &self,
        key: &mut StatefulKey,
        msg: &[u8],
        persist: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<Signature> {
        let n = used(key)?;
        if u64::from(n) >= MAX {
            return Err(Error::KeyExhausted);
        }
        let len = sig_len()?;
        let mut next = Zeroizing::new(key.as_bytes().to_vec());
        next[..4].copy_from_slice(&(n + 1).to_le_bytes());
        persist(&next)?;
        let new_key = StatefulKey::from_bytes(&next, Len::fixed(SK))?;
        let mut sig = vec![0u8; len];
        // SAFETY: next[4..] holds PRIV bytes, msg is valid for its length, sig holds the signature length.
        let rc = unsafe {
            ffi::sign(
                next[4..].as_mut_ptr(),
                n,
                msg.as_ptr(),
                msg.len(),
                sig.as_mut_ptr(),
            )
        };
        // The one-time key counts as used from the moment it was persisted, also when signing failed.
        *key = new_key;
        if rc != 0 {
            return Err(Error::Backend("signing failed"));
        }
        Signature::from_bytes(&sig, Len::range(1, SIG_CAP))
    }

    #[allow(unsafe_code)]
    fn verify(&self, pk: &PublicKey, msg: &[u8], sig: &Signature) -> Result<bool> {
        Len::fixed(PK).check("pk", pk.len())?;
        let len = sig_len()?;
        Len::fixed(len).check("sig", sig.len())?;
        // SAFETY: pk holds 32 bytes; msg and sig are valid for their lengths, and sig has the fixed length.
        let rc = unsafe {
            ffi::verify(
                pk.as_bytes().as_ptr(),
                msg.as_ptr(),
                msg.len(),
                sig.as_bytes().as_ptr(),
                len as core::ffi::c_uint,
            )
        };
        match rc {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Backend("out of memory")),
        }
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn StatefulSign>> {
    Ok(Box::new(Alg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::StreamEntropy;

    #[test]
    fn signs_until_exhausted_and_rejects() {
        let a = new(&Params::new()).unwrap();
        let mut rng = StreamEntropy::new(1 << 20);
        let (pk, mut sk) = a.keygen(&mut rng).unwrap();
        for i in 0..16u64 {
            let mut saved = 0;
            let sig = a
                .sign(&mut sk, b"message", &mut |s| {
                    saved = s.len();
                    Ok(())
                })
                .unwrap();
            assert_eq!(saved, SK);
            assert_eq!(a.remaining(&sk).unwrap(), 15 - i);
            assert!(a.verify(&pk, b"message", &sig).unwrap());
            assert!(!a.verify(&pk, b"messagE", &sig).unwrap());
            let mut bad = sig.as_bytes().to_vec();
            let mid = bad.len() / 2;
            bad[mid] ^= 1;
            let bad = Signature::from_bytes(&bad, Len::range(1, SIG_CAP)).unwrap();
            assert!(!a.verify(&pk, b"message", &bad).unwrap());
        }
        assert!(matches!(
            a.sign(&mut sk, b"m", &mut |_| Ok(())),
            Err(Error::KeyExhausted)
        ));
    }

    #[test]
    fn persist_error_keeps_the_state_and_returns_no_signature() {
        let a = new(&Params::new()).unwrap();
        let mut rng = StreamEntropy::new(1 << 20);
        let (_, mut sk) = a.keygen(&mut rng).unwrap();
        assert!(a
            .sign(&mut sk, b"m", &mut |_| Err(Error::PersistFailed))
            .is_err());
        assert_eq!(a.remaining(&sk).unwrap(), 16);
    }
}
