//! Adapter: Botan 3.14.1 finite-field Diffie-Hellman over RFC 2409 Oakley group 2 (`RFC 5114 section 2.3 (2048-bit MODP, 256-bit subgroup)`), verbatim amalgamation with the namespace
//! renamed -> nextssl `Kex`. Generated wiring, no crypto logic. UNTESTED (not yet compiled).
//! pk = y (big endian, |p| bytes), sk = x (big endian, |p| bytes), ss = raw g^xy mod p (|p| bytes, Botan pads),
//! seed = 48 bytes for Botan's HMAC_DRBG(SHA-512), which picks the exponent. Botan rejects peer values outside (1, p-1).

use core::ffi::c_int;
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};

const P: usize = 256;
const SEED: usize = 48;

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__dh_rfc5114_2048_256__keygen"]
        fn keygen(
            seed: *const u8,
            seedlen: usize,
            sk: *mut u8,
            sklen: usize,
            pk: *mut u8,
            pklen: usize,
        ) -> c_int;
        #[link_name = "nextssl__dh_rfc5114_2048_256__agree"]
        fn agree(
            sk: *const u8,
            sklen: usize,
            peer: *const u8,
            peerlen: usize,
            ss: *mut u8,
            sslen: usize,
        ) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn run_keygen(seed: &[u8], sk: &mut [u8], pk: &mut [u8]) -> bool {
        // SAFETY: every pointer comes from a valid slice and is used only for the length passed with it; the callee
        // keeps no pointer and catches every C++ exception.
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
    pub(super) fn run_agree(sk: &[u8], peer: &[u8], ss: &mut [u8]) -> bool {
        // SAFETY: as above.
        unsafe {
            agree(
                sk.as_ptr(),
                sk.len(),
                peer.as_ptr(),
                peer.len(),
                ss.as_mut_ptr(),
                ss.len(),
            ) == 0
        }
    }
}

struct Dh;

impl Kex for Dh {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(P)),
            sk: Some(Len::fixed(P)),
            ss: Some(Len::fixed(P)),
            seed: Some(Len::fixed(SEED)),
            ..Sizes::NONE
        }
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        let mut sk = Zeroizing::new(vec![0u8; P]);
        let mut pk = vec![0u8; P];
        if !ffi::run_keygen(seed.as_bytes(), &mut sk, &mut pk) {
            return Err(Error::Backend("botan dh keygen"));
        }
        Ok((
            PublicKey::from_vec(pk, Len::fixed(P))?,
            PrivateKey::from_bytes(&sk, Len::fixed(P))?,
        ))
    }

    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        Len::fixed(P).check("sk", sk.len())?;
        Len::fixed(P).check("peer pk", peer_pk.len())?;
        let mut ss = Zeroizing::new(vec![0u8; P]);
        if !ffi::run_agree(sk.as_bytes(), peer_pk.as_bytes(), &mut ss) {
            return Err(Error::InvalidInput("dh: invalid key or zero secret"));
        }
        SharedSecret::from_bytes(&ss, Len::fixed(P))
    }
}

/// Registry constructor (no parameters).
pub fn new(_params: &Params) -> Result<Box<dyn Kex>> {
    Ok(Box::new(Dh))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    /// kat/kat.json: sk (private exponent), peer public value, shared secret Z, all P bytes big-endian.
    #[test]
    fn kat_vectors() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("kat.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let k = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let sk = PrivateKey::from_bytes(&unhex(v["sk_hex"].as_str().unwrap()), Len::fixed(P))
                .unwrap();
            let pk = PublicKey::from_vec(unhex(v["peer_pk_hex"].as_str().unwrap()), Len::fixed(P))
                .unwrap();
            let ss = k.agree(&sk, &pk).unwrap();
            assert_eq!(
                ss.as_bytes(),
                &unhex(v["ss_hex"].as_str().unwrap())[..],
                "{}",
                v["id"]
            );
            n += 1;
        }
        assert!(n >= 8, "too few vectors ran: {n}");
    }
}
