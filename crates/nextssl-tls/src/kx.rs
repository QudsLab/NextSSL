//! Key exchange groups: ML-KEM alone (draft-ietf-tls-mlkem) and the hybrids X25519MLKEM768 and
//! SecP384r1MLKEM1024 (draft-ietf-tls-ecdhe-mlkem). Each is a KEM: the client's key share is the
//! encapsulation key, the server's is the ciphertext (shaped as rustls' aws-lc `pq/mlkem.rs`). The
//! share layout of the hybrids is the algorithm crate's, checked against OpenSSL 3.5.6.

use std::sync::OnceLock;

use nextssl_core::{Ciphertext, Kem, Params, PrivateKey, PublicKey};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

#[derive(Debug)]
pub(crate) struct KemGroup {
    name: NamedGroup,
    get: fn() -> &'static dyn Kem,
}

#[cfg(feature = "commonssl")]
pub(crate) static X25519MLKEM768: KemGroup = KemGroup {
    name: NamedGroup::X25519MLKEM768,
    get: x25519_mlkem768,
};
pub(crate) static SECP384R1MLKEM1024: KemGroup = KemGroup {
    name: NamedGroup::secp384r1MLKEM1024,
    get: secp384r1_mlkem1024,
};
#[cfg(feature = "commonssl")]
pub(crate) static MLKEM768: KemGroup = KemGroup {
    name: NamedGroup::MLKEM768,
    get: mlkem768,
};
pub(crate) static MLKEM1024: KemGroup = KemGroup {
    name: NamedGroup::MLKEM1024,
    get: mlkem1024,
};

macro_rules! kem_ctor {
    ($f:ident, $krate:ident, $what:literal) => {
        fn $f() -> &'static dyn Kem {
            static C: OnceLock<Box<dyn Kem>> = OnceLock::new();
            crate::once(&C, || $krate::new(&Params::new()), $what)
        }
    };
}
#[cfg(feature = "commonssl")]
kem_ctor!(
    x25519_mlkem768,
    nextssl_algo_x25519_mlkem768,
    "x25519-mlkem768"
);
kem_ctor!(
    secp384r1_mlkem1024,
    nextssl_algo_secp384r1_mlkem1024,
    "secp384r1-mlkem1024"
);
#[cfg(feature = "commonssl")]
kem_ctor!(mlkem768, nextssl_algo_ml_kem_768_libcrux, "ml-kem-768");
kem_ctor!(mlkem1024, nextssl_algo_ml_kem_1024_libcrux, "ml-kem-1024");

fn invalid_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

impl SupportedKxGroup for KemGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let kem = (self.get)();
        let mut rng = crate::rng::entropy().map_err(|_| Error::General("no OS entropy".into()))?;
        let (pk, sk) = kem
            .keygen(&mut *rng)
            .map_err(|_| Error::General("key generation failed".into()))?;
        Ok(Box::new(Active {
            name: self.name,
            get: self.get,
            sk,
            pk: pk.as_bytes().to_vec(),
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let kem = (self.get)();
        let len = kem.sizes().pk.ok_or_else(invalid_share)?;
        let pk = PublicKey::from_bytes(client_share, len).map_err(|_| invalid_share())?;
        let mut rng = crate::rng::entropy().map_err(|_| Error::General("no OS entropy".into()))?;
        let (ct, ss) = kem.encaps(&pk, &mut *rng).map_err(|_| invalid_share())?;
        Ok(CompletedKeyExchange {
            group: self.name,
            pub_key: ct.as_bytes().to_vec(),
            secret: SharedSecret::from(ss.as_bytes()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    name: NamedGroup,
    get: fn() -> &'static dyn Kem,
    sk: PrivateKey,
    pk: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    /// `peer_pub_key` is the server's ciphertext.
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let kem = (self.get)();
        let len = kem.sizes().ct.ok_or_else(invalid_share)?;
        let ct = Ciphertext::from_bytes(peer_pub_key, len).map_err(|_| invalid_share())?;
        let ss = kem.decaps(&self.sk, &ct).map_err(|_| invalid_share())?;
        Ok(SharedSecret::from(ss.as_bytes()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pk
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}
