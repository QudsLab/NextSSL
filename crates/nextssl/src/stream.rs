//! Incremental (init / update / final) hash, XOF and MAC for inputs that do not fit in memory.
//! Safe and standard tiers only, like the rest of this crate.
//!
//! ```no_run
//! let mut h = nextssl::Hasher::new("sha3-512")?;
//! h.update(b"part one")?;
//! h.update(b"part two")?;
//! let digest = h.finish()?;
//! # Ok::<(), nextssl::Error>(())
//! ```
//!
//! An algorithm without an incremental path in its glue returns `Error::Unsupported` from `new`
//! (the one-shot functions still work); it is never emulated by buffering.

use nextssl_core::{check_len, ct_eq, Params, Stream, MAX_INPUT_LEN};
use nextssl_registry::{all, new_hash_in, new_mac_in, new_xof_in, Policy};

use crate::{Error, Result, SymmetricKey, Zeroizing};

fn feed(s: &mut dyn Stream, data: &[u8]) -> Result<()> {
    check_len("input", data.len(), 0, MAX_INPUT_LEN)?;
    s.update(data)
}

/// Incremental hash; the digest has the algorithm's fixed length.
pub struct Hasher {
    s: Box<dyn Stream>,
    n: usize,
}

impl Hasher {
    pub fn new(alg: &str) -> Result<Self> {
        Self::with(alg, &Params::new())
    }

    /// With explicit parameters (validated against the algorithm schema).
    pub fn with(alg: &str, params: &Params) -> Result<Self> {
        let h = new_hash_in(all(), Policy::Safe, alg, params)?;
        Ok(Self {
            s: h.start()?,
            n: h.output_len(),
        })
    }

    /// Up to 256 MiB per call.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        feed(&mut *self.s, data)
    }

    pub fn finish(self) -> Result<Vec<u8>> {
        let mut out = vec![0u8; self.n];
        self.s.finish(&mut out)?;
        Ok(out)
    }
}

/// Incremental XOF; the output length is chosen at the end.
pub struct XofStream {
    s: Box<dyn Stream>,
}

impl XofStream {
    pub fn new(alg: &str) -> Result<Self> {
        Self::with(alg, &Params::new())
    }

    pub fn with(alg: &str, params: &Params) -> Result<Self> {
        Ok(Self {
            s: new_xof_in(all(), Policy::Safe, alg, params)?.start()?,
        })
    }

    /// Up to 256 MiB per call.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        feed(&mut *self.s, data)
    }

    /// Exactly `out_len` bytes (1..=256 MiB).
    pub fn finish(self, out_len: usize) -> Result<Zeroizing<Vec<u8>>> {
        check_len("out", out_len, 1, MAX_INPUT_LEN)?;
        let mut out = Zeroizing::new(vec![0u8; out_len]);
        self.s.finish(&mut out)?;
        Ok(out)
    }
}

/// Incremental MAC with the algorithm's full tag length (same tag as [`crate::mac`]).
pub struct MacStream {
    s: Box<dyn Stream>,
    n: usize,
}

impl MacStream {
    pub fn new(alg: &str, key: &SymmetricKey) -> Result<Self> {
        let m = new_mac_in(all(), Policy::Safe, alg, &Params::new())?;
        let n = m.sizes().tag.ok_or(Error::Unsupported)?.max();
        Ok(Self {
            s: m.start(key)?,
            n,
        })
    }

    /// Up to 256 MiB per call.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        feed(&mut *self.s, data)
    }

    pub fn finish(self) -> Result<Vec<u8>> {
        let mut tag = vec![0u8; self.n];
        self.s.finish(&mut tag)?;
        Ok(tag)
    }

    /// Constant-time check. A tag of another length is `Err`, a wrong tag is `Ok(false)`.
    pub fn verify(self, tag: &[u8]) -> Result<bool> {
        check_len("tag", tag.len(), self.n, self.n)?;
        let mut mine = Zeroizing::new(vec![0u8; self.n]);
        self.s.finish(&mut mine)?;
        Ok(ct_eq(&mine, tag))
    }
}
