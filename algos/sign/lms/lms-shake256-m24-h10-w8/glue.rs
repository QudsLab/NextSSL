//! Adapter: Botan HSS-LMS (verbatim amalgamation, namespace renamed) -> nextssl `StatefulSign`,
//! LMS SHAKE256-M24 H10, LMOTS W8 (NIST SP 800-208), single tree, 1024 signatures. Generated wiring, no crypto logic.
//!
//! pk = HSS public key (L = 1), sig = HSS signature, sk = Botan's private key encoding
//! (L, next index, type codes, seed, identifier). Keygen is deterministic from `seed || identifier`.
//! `sign` hands the advanced key to `persist` before any signature leaves this function. Botan also keeps a
//! process-wide record of the highest index used per key, so an older state cannot reuse an index in the same
//! process; across processes only the persisted state protects against reuse.

use nextssl_core::{
    Error, Len, Params, PublicKey, Result, Seed, Signature, Sizes, StatefulKey, StatefulSign,
    Zeroizing,
};

/// Hash output length.
const N: usize = 24;
/// Tree height.
const H: usize = 10;
const LMS_TYPE: u32 = 0x15;
const OTS_TYPE: u32 = 0x10;
const IDENT: usize = 16;
const SEED: usize = N + IDENT;
const PK: usize = 4 + 4 + 4 + IDENT + N;
const SK: usize = 4 + 8 + 4 + 4 + N + IDENT;
/// Winternitz W8 chain count.
const P: usize = 26;
const SIG: usize = 4 + 4 + 4 + N * (1 + P) + 4 + N * H;
const MAX: u64 = 1 << H;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;

    extern "C" {
        #[link_name = "nextssl__lms_shake256_m24_h10_w8__public_key"]
        pub fn public_key(sk: *const u8, sklen: usize, pk: *mut u8, pklen: usize) -> c_int;
        #[link_name = "nextssl__lms_shake256_m24_h10_w8__remaining"]
        pub fn remaining(sk: *const u8, sklen: usize, out: *mut u64) -> c_int;
        #[link_name = "nextssl__lms_shake256_m24_h10_w8__sign"]
        pub fn sign(
            sk: *const u8,
            sklen: usize,
            msg: *const u8,
            msglen: usize,
            sig: *mut u8,
            siglen: usize,
            sk_out: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__lms_shake256_m24_h10_w8__verify"]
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

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Checks a serialized private key of this parameter set and returns its next leaf index.
fn index(sk: &[u8]) -> Result<u64> {
    Len::fixed(SK).check("sk", sk.len())?;
    let mut idx = [0u8; 8];
    idx.copy_from_slice(&sk[4..12]);
    let idx = u64::from_be_bytes(idx);
    if be32(sk, 0) != 1 || idx > MAX || be32(sk, 12) != LMS_TYPE || be32(sk, 16) != OTS_TYPE {
        return Err(Error::InvalidInput("malformed LMS key state"));
    }
    Ok(idx)
}

struct Alg;

impl StatefulSign for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            sig: Some(Len::fixed(SIG)),
            seed: Some(Len::fixed(SEED)),
            ..Sizes::NONE
        }
    }

    fn max_signatures(&self) -> u64 {
        MAX
    }

    fn remaining(&self, key: &StatefulKey) -> Result<u64> {
        let sk = key.as_bytes();
        if index(sk)? == MAX {
            return Ok(0);
        }
        let mut left = 0u64;
        // SAFETY: sk is valid for sk.len() bytes and `left` is a valid u64 output.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::remaining(sk.as_ptr(), sk.len(), &mut left) };
        if rc != 0 {
            return Err(Error::InvalidInput("malformed LMS key state"));
        }
        Ok(left)
    }

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, StatefulKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        let mut sk = Zeroizing::new(Vec::with_capacity(SK));
        sk.extend_from_slice(&1u32.to_be_bytes());
        sk.extend_from_slice(&0u64.to_be_bytes());
        sk.extend_from_slice(&LMS_TYPE.to_be_bytes());
        sk.extend_from_slice(&OTS_TYPE.to_be_bytes());
        sk.extend_from_slice(seed.as_bytes());
        let mut pk = vec![0u8; PK];
        // SAFETY: sk and pk are valid for the lengths passed.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::public_key(sk.as_ptr(), sk.len(), pk.as_mut_ptr(), pk.len()) };
        if rc != 0 {
            return Err(Error::Backend("LMS keygen failed"));
        }
        Ok((
            PublicKey::from_vec(pk, Len::fixed(PK))?,
            StatefulKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    fn sign(
        &self,
        key: &mut StatefulKey,
        msg: &[u8],
        persist: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<Signature> {
        if self.remaining(key)? == 0 {
            return Err(Error::KeyExhausted);
        }
        let mut sig = vec![0u8; SIG];
        let mut next = Zeroizing::new(vec![0u8; SK]);
        let old = Zeroizing::new(key.as_bytes().to_vec());
        // Reserve the leaf first: the advanced state is stored before the C code signs, so a failed
        // persist consumes nothing and no signature can exist without its state on record.
        let mut reserved = old.clone();
        reserved[4..12].copy_from_slice(&(index(&old)? + 1).to_be_bytes());
        persist(&reserved)?;
        *key = StatefulKey::from_bytes(&reserved, Len::fixed(SK))?;
        // SAFETY: every pointer is valid for the length passed; sk_out has old.len() == SK bytes.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::sign(
                old.as_ptr(),
                old.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_mut_ptr(),
                sig.len(),
                next.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("LMS sign failed"));
        }
        // An old state reused in this process makes Botan sign with a later leaf: store that state too.
        if next[..] != reserved[..] {
            persist(&next)?;
            *key = StatefulKey::from_bytes(&next, Len::fixed(SK))?;
        }
        Signature::from_vec(sig, Len::fixed(SIG))
    }

    fn verify(&self, pk: &PublicKey, msg: &[u8], sig: &Signature) -> Result<bool> {
        Len::fixed(PK).check("pk", pk.len())?;
        Len::fixed(SIG).check("sig", sig.len())?;
        let (pk, sig) = (pk.as_bytes(), sig.as_bytes());
        if be32(pk, 0) != 1 || be32(pk, 4) != LMS_TYPE || be32(pk, 8) != OTS_TYPE {
            return Err(Error::InvalidInput("malformed LMS public key"));
        }
        // Nspk = 0, leaf index in range, both embedded type codes: otherwise the signature cannot verify.
        let q = u64::from(be32(sig, 4));
        if be32(sig, 0) != 0
            || q >= MAX
            || be32(sig, 8) != OTS_TYPE
            || be32(sig, 12 + N * (1 + P)) != LMS_TYPE
        {
            return Ok(false);
        }
        // SAFETY: every pointer is valid for the length passed.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::verify(
                pk.as_ptr(),
                pk.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
                sig.len(),
            )
        };
        match rc {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(Error::Backend("LMS verify failed")),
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

    #[test]
    fn sizes_and_malformed_input() {
        let a = new(&Params::new()).unwrap();
        let bad = StatefulKey::from_bytes(&[0u8; SK], Len::fixed(SK)).unwrap();
        assert!(a.remaining(&bad).is_err());
        let pk = PublicKey::from_vec(vec![0; PK], Len::fixed(PK)).unwrap();
        let sig = Signature::from_vec(vec![0; SIG], Len::fixed(SIG)).unwrap();
        assert!(a.verify(&pk, b"m", &sig).is_err());
    }

    #[test]
    #[ignore = "deep test (~27 s in CI): run with --ignored"]
    fn sign_verify_and_state() {
        let a = new(&Params::new()).unwrap();
        let seed = Seed::from_bytes(&[0x21; SEED], Len::fixed(SEED)).unwrap();
        let (pk, mut key) = a.keygen_from_seed(&seed).unwrap();
        let before = a.remaining(&key).unwrap();
        assert!(matches!(
            a.sign(&mut key, b"m", &mut |_| Err(Error::PersistFailed)),
            Err(Error::PersistFailed)
        ));
        let sig = a.sign(&mut key, b"m", &mut |_| Ok(())).unwrap();
        assert!(a.remaining(&key).unwrap() < before);
        assert!(a.verify(&pk, b"m", &sig).unwrap());
        assert!(!a.verify(&pk, b"n", &sig).unwrap());
    }
}
