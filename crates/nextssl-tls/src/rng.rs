//! Randomness: the OS entropy crate, for rustls (`SecureRandom`) and for our own key generation.

use nextssl_core::{EntropySource, Params};
use rustls::crypto::{GetRandomFailed, SecureRandom};

#[derive(Debug)]
pub(crate) struct Rng;

impl SecureRandom for Rng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        let mut src = entropy().map_err(|_| GetRandomFailed)?;
        src.fill(buf).map_err(|_| GetRandomFailed)
    }
}

/// A fresh OS entropy source (it holds no state worth keeping between calls).
pub(crate) fn entropy() -> nextssl_core::Result<Box<dyn EntropySource>> {
    nextssl_algo_os_entropy::new(&Params::new())
}
