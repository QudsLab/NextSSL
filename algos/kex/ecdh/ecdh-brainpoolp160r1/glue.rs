//! Adapter: Crypto++ ECDH over the prime curve brainpoolp160r1 (ECP; verbatim Crypto++ sources, namespace renamed) ->
//! nextssl `Kex`. Generated wiring, no crypto logic.
//! pk = uncompressed point (04 || x || y), sk = private scalar (big endian), ss = x coordinate (field bytes),
//! seed = 48 bytes for Crypto++'s HMAC_DRBG<SHA256>. Crypto++ validates the peer point (Agree(..., true)).

use core::ffi::c_int;
use nextssl_core::{
    Error, Kex, Len, Params, PrivateKey, PublicKey, Result, Seed, SharedSecret, Sizes, Zeroizing,
};

const FIELD: usize = 20;
const PK: usize = 1 + 2 * FIELD;
const SK: usize = 20;
const SS: usize = FIELD;
const SEED: usize = 48;

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__ecdh_brainpoolp160r1__keygen"]
        fn keygen(
            seed: *const u8,
            seedlen: usize,
            sk: *mut u8,
            sklen: usize,
            pk: *mut u8,
            pklen: usize,
        ) -> c_int;
        #[link_name = "nextssl__ecdh_brainpoolp160r1__agree"]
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

struct Ecdh;

impl Kex for Ecdh {
    fn sizes(&self) -> Sizes {
        Sizes {
            pk: Some(Len::fixed(PK)),
            sk: Some(Len::fixed(SK)),
            ss: Some(Len::fixed(SS)),
            seed: Some(Len::fixed(SEED)),
            ..Sizes::NONE
        }
    }

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)> {
        Len::fixed(SEED).check("seed", seed.len())?;
        let mut sk = Zeroizing::new(vec![0u8; SK]);
        let mut pk = vec![0u8; PK];
        if !ffi::run_keygen(seed.as_bytes(), &mut sk, &mut pk) {
            return Err(Error::Backend("crypto++ ecdh keygen"));
        }
        Ok((
            PublicKey::from_vec(pk, Len::fixed(PK))?,
            PrivateKey::from_bytes(&sk, Len::fixed(SK))?,
        ))
    }

    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret> {
        Len::fixed(SK).check("sk", sk.len())?;
        Len::fixed(PK).check("peer pk", peer_pk.len())?;
        let mut ss = Zeroizing::new(vec![0u8; SS]);
        if !ffi::run_agree(sk.as_bytes(), peer_pk.as_bytes(), &mut ss) {
            return Err(Error::InvalidInput("ecdh: invalid key or zero secret"));
        }
        SharedSecret::from_bytes(&ss, Len::fixed(SS))
    }
}

/// Registry constructor (no parameters).
pub fn new(_params: &Params) -> Result<Box<dyn Kex>> {
    Ok(Box::new(Ecdh))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    /// kat/kat.json: OpenSSL-made vectors (sk, peer point, shared x-coordinate).
    #[test]
    fn openssl_differential() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("kat.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let k = new(&Params::new()).unwrap();
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let sk = PrivateKey::from_bytes(&unhex(v["sk_hex"].as_str().unwrap()), Len::fixed(SK))
                .unwrap();
            let pk = PublicKey::from_vec(unhex(v["peer_pk_hex"].as_str().unwrap()), Len::fixed(PK))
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
        assert!(n >= 12, "too few vectors ran: {n}");
    }

    #[test]
    fn round_trip_and_bad_point() {
        let k = new(&Params::new()).unwrap();
        let (pa, sa) = k
            .keypair_from_seed(&Seed::from_bytes(&[1u8; SEED], Len::fixed(SEED)).unwrap())
            .unwrap();
        let (pb, sb) = k
            .keypair_from_seed(&Seed::from_bytes(&[2u8; SEED], Len::fixed(SEED)).unwrap())
            .unwrap();
        assert_eq!(
            k.agree(&sa, &pb).unwrap().as_bytes(),
            k.agree(&sb, &pa).unwrap().as_bytes()
        );
        let mut bad = pb.as_bytes().to_vec();
        bad[PK - 1] ^= 1;
        assert!(k
            .agree(&sa, &PublicKey::from_vec(bad, Len::fixed(PK)).unwrap())
            .is_err());
    }
}
