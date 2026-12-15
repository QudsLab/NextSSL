//! Hashes for the handshake transcript.
//!
//! rustls forks the transcript hash (`fork_finish`) several times during a handshake; the NextSSL
//! `Stream` trait has no state copy, so the context keeps the transcript bytes and hashes them on
//! demand. A handshake is a few kilobytes (tens with ML-DSA certificates), so this costs little and
//! needs no new hashing code. The transcript holds handshake messages, not keys.

use std::sync::OnceLock;

use nextssl_core::Params;
use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};

pub(crate) struct NslHash {
    alg: HashAlgorithm,
    get: fn() -> &'static dyn nextssl_core::Hash,
}

#[cfg(feature = "commonssl")]
pub(crate) static SHA256: NslHash = NslHash {
    alg: HashAlgorithm::SHA256,
    get: sha256,
};
pub(crate) static SHA384: NslHash = NslHash {
    alg: HashAlgorithm::SHA384,
    get: sha384,
};

#[cfg(feature = "commonssl")]
pub(crate) fn sha256() -> &'static dyn nextssl_core::Hash {
    static C: OnceLock<Box<dyn nextssl_core::Hash>> = OnceLock::new();
    crate::once(&C, || nextssl_algo_sha256::new(&Params::new()), "sha256")
}

pub(crate) fn sha384() -> &'static dyn nextssl_core::Hash {
    static C: OnceLock<Box<dyn nextssl_core::Hash>> = OnceLock::new();
    crate::once(
        &C,
        || nextssl_algo_sha384_ossl::new(&Params::new()),
        "sha384",
    )
}

fn digest(h: &dyn nextssl_core::Hash, data: &[u8]) -> Output {
    let mut out = [0u8; 64];
    let n = h.output_len();
    match h.digest(data, &mut out[..n]) {
        Ok(()) => Output::new(&out[..n]),
        // Only a wrong output length can fail, and `n` is the hash's own length.
        Err(e) => panic!("nextssl-tls: digest failed: {e}"),
    }
}

impl Hash for NslHash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Transcript {
            get: self.get,
            buf: Vec::new(),
        })
    }

    fn hash(&self, data: &[u8]) -> Output {
        digest((self.get)(), data)
    }

    fn output_len(&self) -> usize {
        (self.get)().output_len()
    }

    fn algorithm(&self) -> HashAlgorithm {
        self.alg
    }
}

#[derive(Clone)]
struct Transcript {
    get: fn() -> &'static dyn nextssl_core::Hash,
    buf: Vec<u8>,
}

impl Context for Transcript {
    fn fork_finish(&self) -> Output {
        digest((self.get)(), &self.buf)
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(self.clone())
    }

    fn finish(self: Box<Self>) -> Output {
        digest((self.get)(), &self.buf)
    }

    fn update(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }
}
