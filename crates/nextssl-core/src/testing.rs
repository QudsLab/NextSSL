//! Deterministic entropy for KAT runners and tests. Compiled only with `cfg(test)` or the
//! `testing` cargo feature, which no release build enables. It is a separate type: nothing
//! can swap it in for the OS RNG at run time.

use crate::{EntropySource, Error, Result};
use alloc::vec::Vec;
use zeroize::Zeroize;

/// Hands out a fixed byte string, in order. Running dry is an error, so a KAT that consumes
/// a different amount of randomness than expected fails loudly.
pub struct FixedEntropy {
    bytes: Vec<u8>,
    pos: usize,
}

impl FixedEntropy {
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            pos: 0,
        }
    }

    /// Bytes not consumed yet.
    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }
}

impl Drop for FixedEntropy {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl EntropySource for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        if out.len() > self.remaining() {
            return Err(Error::EntropyFailure("fixed entropy exhausted"));
        }
        out.copy_from_slice(&self.bytes[self.pos..self.pos + out.len()]);
        self.pos += out.len();
        Ok(())
    }
}

/// A deterministic, non-secret splitmix64 byte stream for round-trip tests whose upstream draws
/// an amount of randomness that depends on rejection sampling (prime search, masking shares,
/// invertibility retries). It is bounded: after `limit` bytes it fails like `FixedEntropy`, so a
/// loop that never terminates still ends in an explicit error. Byte `i` equals the stream the
/// glue tests built inline: `splitmix64((i + 1) * 0x9E3779B97F4A7C15)` truncated to a byte.
pub struct StreamEntropy {
    pos: u64,
    limit: u64,
}

impl StreamEntropy {
    pub fn new(limit: usize) -> Self {
        Self {
            pos: 0,
            limit: limit as u64,
        }
    }

    /// Bytes handed out so far.
    pub fn used(&self) -> usize {
        self.pos as usize
    }
}

impl EntropySource for StreamEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        if out.len() as u64 > self.limit - self.pos {
            return Err(Error::EntropyFailure("stream entropy limit reached"));
        }
        for b in out.iter_mut() {
            self.pos += 1;
            let x = self.pos.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *b = (x ^ (x >> 31)) as u8;
        }
        Ok(())
    }
}
