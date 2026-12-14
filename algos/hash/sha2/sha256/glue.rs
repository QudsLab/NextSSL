//! Adapter: RustCrypto `sha2` -> nextssl `Hash`.

use nextssl_core::{Error, Hash, Params, Result, Stream};
use sha2::{Digest, Sha256};

const OUT_LEN: usize = 32;

struct Sha256Hash;

impl Hash for Sha256Hash {
    fn output_len(&self) -> usize {
        OUT_LEN
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        if out.len() != OUT_LEN {
            return Err(Error::BadOutputLen {
                expected: OUT_LEN,
                got: out.len(),
            });
        }
        out.copy_from_slice(Sha256::digest(data).as_slice());
        Ok(())
    }

    fn start(&self) -> Result<Box<dyn Stream>> {
        Ok(Box::new(St(<Sha256 as Digest>::new())))
    }
}

/// Incremental state: the upstream's own `update` / `finalize`.
struct St(Sha256);

impl Stream for St {
    fn update(&mut self, data: &[u8]) -> Result<()> {
        Digest::update(&mut self.0, data);
        Ok(())
    }

    fn finish(self: Box<Self>, out: &mut [u8]) -> Result<()> {
        if out.len() != OUT_LEN {
            return Err(Error::BadOutputLen {
                expected: OUT_LEN,
                got: out.len(),
            });
        }
        out.copy_from_slice(Digest::finalize(self.0).as_slice());
        Ok(())
    }
}

/// Registry constructor. SHA-256 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
    Ok(Box::new(Sha256Hash))
}
