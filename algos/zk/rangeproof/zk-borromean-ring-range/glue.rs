//! Adapter: libsecp256k1-zkp rangeproof (Borromean ring signatures) -> nextssl `Zk`. The C side is the verbatim
//! upstream and shim.c (calls of the public API only); this file checks every length.
//!
//! params for `setup` = empty (64 bits) or one byte n in {8, 16, 32, 64}. statement = 33-byte Pedersen commitment.
//! witness = value (u64 little endian, below 2^n) || blinding (32 bytes). The nonce is drawn from the entropy source.

use core::ffi::c_int;
use nextssl_core::{EntropySource, Error, Params, Result, Zeroizing, Zk};

const COMMIT: usize = 33;
/// SECP256K1_RANGEPROOF_MAX proof size (64 bits, exponent 0).
const MAX_PROOF: usize = 5134;
const MIN_PROOF: usize = 65;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__zk_borromean_ring_range__rp_commit"]
        pub fn commit(out: *mut u8, blind: *const u8, value: u64) -> c_int;
        #[link_name = "nextssl__zk_borromean_ring_range__rp_prove"]
        pub fn prove(
            proof: *mut u8,
            plen: *mut usize,
            commit: *const u8,
            blind: *const u8,
            nonce: *const u8,
            value: u64,
            bits: c_int,
        ) -> c_int;
        #[link_name = "nextssl__zk_borromean_ring_range__rp_verify"]
        pub fn verify(commit: *const u8, proof: *const u8, plen: usize, max: *mut u64) -> c_int;
    }
}

fn bits_of(setup: &[u8]) -> Result<u32> {
    match setup {
        [n] if matches!(*n, 8 | 16 | 32 | 64) => Ok(u32::from(*n)),
        _ => Err(Error::InvalidInput(
            "rangeproof setup must be one byte in {8, 16, 32, 64}",
        )),
    }
}

fn max_of(bits: u32) -> u64 {
    u64::MAX >> (64 - bits)
}

#[allow(unsafe_code)]
fn commitment(blind: &[u8; 32], value: u64) -> Result<[u8; COMMIT]> {
    let mut out = [0u8; COMMIT];
    // SAFETY: out is 33 bytes and blind 32 bytes, exactly what the callee writes and reads.
    let ok = unsafe { ffi::commit(out.as_mut_ptr(), blind.as_ptr(), value) };
    if ok != 1 {
        return Err(Error::InvalidInput("blinding or value is out of range"));
    }
    Ok(out)
}

struct Alg;

impl Zk for Alg {
    fn setup(&self, params: &[u8], _rng: &mut dyn EntropySource) -> Result<Vec<u8>> {
        match params {
            [] => Ok(vec![64]),
            p => bits_of(p).map(|n| vec![n as u8]),
        }
    }

    fn prove(
        &self,
        setup: &[u8],
        statement: &[u8],
        witness: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        let bits = bits_of(setup)?;
        nextssl_core::check_len("statement", statement.len(), COMMIT, COMMIT)?;
        nextssl_core::check_len("witness", witness.len(), 40, 40)?;
        let mut vb = Zeroizing::new([0u8; 8]);
        vb.copy_from_slice(&witness[..8]);
        let value = u64::from_le_bytes(*vb);
        if value > max_of(bits) {
            return Err(Error::InvalidInput("value does not fit the range"));
        }
        let mut blind = Zeroizing::new([0u8; 32]);
        blind.copy_from_slice(&witness[8..]);
        if commitment(&blind, value)? != statement {
            return Err(Error::InvalidInput(
                "statement is not the commitment of the witness",
            ));
        }
        let mut nonce = Zeroizing::new([0u8; 32]);
        rng.fill(&mut nonce[..])?;
        let mut proof = vec![0u8; MAX_PROOF];
        let mut len = proof.len();
        // SAFETY: proof has `len` writable bytes (the callee respects *plen); statement is 33 bytes, blind and
        // nonce 32 bytes each; bits is 8..=64.
        #[allow(unsafe_code)]
        let ok = unsafe {
            ffi::prove(
                proof.as_mut_ptr(),
                &mut len,
                statement.as_ptr(),
                blind.as_ptr(),
                nonce.as_ptr(),
                value,
                bits as c_int,
            )
        };
        if ok != 1 || len > MAX_PROOF {
            return Err(Error::Backend("rangeproof sign failed"));
        }
        proof.truncate(len);
        Ok(proof)
    }

    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool> {
        let bits = bits_of(setup)?;
        nextssl_core::check_len("statement", statement.len(), COMMIT, COMMIT)?;
        nextssl_core::check_len("proof", proof.len(), MIN_PROOF, MAX_PROOF)?;
        let mut max = 0u64;
        // SAFETY: statement is 33 bytes; the callee parses `proof` within its given length.
        #[allow(unsafe_code)]
        let rc = unsafe { ffi::verify(statement.as_ptr(), proof.as_ptr(), proof.len(), &mut max) };
        match rc {
            1 => Ok(max <= max_of(bits)),
            0 => Ok(false),
            _ => Err(Error::InvalidInput("malformed commitment")),
        }
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Zk>> {
    Ok(Box::new(Alg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::testing::FixedEntropy;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn upstream_fixed_vectors() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let mut n = 0;
        for v in j["vectors"].as_array().unwrap() {
            let c = unhex(v["commit_hex"].as_str().unwrap());
            let mut p = unhex(v["proof_hex"].as_str().unwrap());
            assert!(Alg.verify(&[64], &c, &p).unwrap(), "{}", v["id"]);
            let last = p.len() - 1;
            p[last] ^= 1;
            assert!(!Alg.verify(&[64], &c, &p).unwrap());
            n += 1;
        }
        assert_eq!(n, 3);
    }

    #[test]
    fn roundtrip_and_rejects() {
        let mut rng = FixedEntropy::new(&[9u8; 64]);
        let mut w = 200u64.to_le_bytes().to_vec();
        w.extend_from_slice(&[3u8; 32]);
        let c = commitment(&[3u8; 32], 200).unwrap();
        let p = Alg.prove(&[8], &c, &w, &mut rng).unwrap();
        assert!(Alg.verify(&[8], &c, &p).unwrap());
        let big = commitment(&[3u8; 32], 1000).unwrap();
        assert!(!Alg.verify(&[8], &big, &p).unwrap());
        assert!(Alg.verify(&[8], &c, &p[..64]).is_err());
        assert!(Alg.verify(&[8], &c[..32], &p).is_err());
        assert!(Alg.verify(&[7], &c, &p).is_err());
        assert!(Alg.prove(&[8], &big, &w, &mut rng).is_err());
    }
}
