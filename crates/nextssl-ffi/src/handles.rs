//! Table of live objects behind opaque `u64` handles (DRBG, PAKE and threshold sessions,
//! incremental hash / XOF / MAC streams, prepared signing keys, TLS configurations and connections).
//!
//! A handle is a counter value, never a pointer, and is never reused, so a stale or forged
//! handle is `NEXTSSL_ERR_BAD_HANDLE` instead of memory corruption. The table is bounded.

use crate::ops::Fail;
use crate::reg::Policy;
use nextssl_core::{Drbg, Error, PakeState, SigningKey, Stream, ThresholdState};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::{Mutex, MutexGuard, PoisonError};

#[cfg(not(feature = "one-table"))]
use nextssl_tls::rustls::{ClientConfig, ServerConfig};
#[cfg(not(feature = "one-table"))]
use nextssl_tls::Profile;

#[cfg(not(feature = "one-table"))]
use crate::tls::TlsConn;

/// Most live handles at once.
pub const NEXTSSL_MAX_HANDLES: usize = 4096;

pub enum Obj {
    Drbg(Box<dyn Drbg>),
    Pake(Box<dyn PakeState>),
    Threshold(Box<dyn ThresholdState>),
    Stream(StreamObj),
    /// A prepared signing key and the policy it was opened under (it picks the RNG).
    Signer(Arc<dyn SigningKey>, Policy),
    #[cfg(not(feature = "one-table"))]
    TlsClient(Arc<ClientConfig>, Profile),
    #[cfg(not(feature = "one-table"))]
    TlsServer(Arc<ServerConfig>, Profile),
    #[cfg(not(feature = "one-table"))]
    Tls(Box<TlsConn>),
}

/// An open hash / XOF / MAC stream and the output it must produce.
pub struct StreamObj {
    pub s: Box<dyn Stream>,
    /// `Some(n)`: hash digest or MAC tag of exactly `n` bytes (fixed at start); `None`: XOF,
    /// the caller picks the length at final.
    pub out: Option<usize>,
    /// MAC streams may end with a constant-time verify instead of returning the tag.
    pub mac: bool,
}

static TABLE: Mutex<BTreeMap<u64, Obj>> = Mutex::new(BTreeMap::new());
static NEXT: AtomicU64 = AtomicU64::new(1);

fn table() -> MutexGuard<'static, BTreeMap<u64, Obj>> {
    TABLE.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn insert(obj: Obj) -> Result<u64, Fail> {
    let mut t = table();
    if t.len() >= NEXTSSL_MAX_HANDLES {
        return Err(Error::Backend("too many open handles").into());
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    t.insert(id, obj);
    Ok(id)
}

/// Puts an object back under an id it was taken from (state machines advance by value).
/// The bound still holds: if other handles filled the table meanwhile, the session ends with
/// an explicit error (its state is dropped and wiped) instead of exceeding the limit.
pub fn restore(id: u64, obj: Obj) -> Result<(), Fail> {
    let mut t = table();
    if t.len() >= NEXTSSL_MAX_HANDLES {
        return Err(Error::Backend("too many open handles").into());
    }
    t.insert(id, obj);
    Ok(())
}

pub fn remove(id: u64) -> Result<Obj, Fail> {
    table().remove(&id).ok_or(Fail::BadHandle)
}

fn remove_if(id: u64, want: impl Fn(&Obj) -> bool) -> Result<Obj, Fail> {
    let mut t = table();
    match t.get(&id) {
        Some(o) if want(o) => t.remove(&id).ok_or(Fail::BadHandle),
        _ => Err(Fail::BadHandle),
    }
}

pub fn remove_drbg(id: u64) -> Result<Obj, Fail> {
    remove_if(id, |o| matches!(o, Obj::Drbg(_)))
}

pub fn remove_pake(id: u64) -> Result<Obj, Fail> {
    remove_if(id, |o| matches!(o, Obj::Pake(_)))
}

pub fn remove_threshold(id: u64) -> Result<Obj, Fail> {
    remove_if(id, |o| matches!(o, Obj::Threshold(_)))
}

/// Takes a stream out of the table (it is put back with [`restore`] after an update), so a long
/// update does not hold the table lock. Using one handle from two threads at once is a caller
/// error and shows up as `NEXTSSL_ERR_BAD_HANDLE`, never as shared state.
pub fn remove_stream(id: u64) -> Result<StreamObj, Fail> {
    match remove_if(id, |o| matches!(o, Obj::Stream(_)))? {
        Obj::Stream(s) => Ok(s),
        _ => Err(Fail::BadHandle),
    }
}

/// Reads the output rule of a stream without taking it: `(out, mac)`.
pub fn stream_shape(id: u64) -> Result<(Option<usize>, bool), Fail> {
    match table().get(&id) {
        Some(Obj::Stream(s)) => Ok((s.out, s.mac)),
        _ => Err(Fail::BadHandle),
    }
}

#[cfg(not(feature = "one-table"))]
/// A TLS client configuration (shared, the handle stays in the table).
pub fn tls_client(id: u64) -> Result<(Arc<ClientConfig>, Profile), Fail> {
    match table().get(&id) {
        Some(Obj::TlsClient(c, p)) => Ok((c.clone(), *p)),
        _ => Err(Fail::BadHandle),
    }
}

#[cfg(not(feature = "one-table"))]
/// A TLS server configuration (shared, the handle stays in the table).
pub fn tls_server(id: u64) -> Result<(Arc<ServerConfig>, Profile), Fail> {
    match table().get(&id) {
        Some(Obj::TlsServer(c, p)) => Ok((c.clone(), *p)),
        _ => Err(Fail::BadHandle),
    }
}

#[cfg(not(feature = "one-table"))]
/// Takes a TLS connection out (put back with [`restore`]), like [`remove_stream`].
pub fn remove_tls(id: u64) -> Result<Box<TlsConn>, Fail> {
    match remove_if(id, |o| matches!(o, Obj::Tls(_)))? {
        Obj::Tls(c) => Ok(c),
        _ => Err(Fail::BadHandle),
    }
}

/// Removes a TLS configuration; connections made from it keep working.
#[cfg(not(feature = "one-table"))]
pub fn remove_tls_config(id: u64) -> Result<(), Fail> {
    remove_if(id, |o| matches!(o, Obj::TlsClient(..) | Obj::TlsServer(..))).map(drop)
}

/// Runs `f` on the DRBG behind `id`.
/// A prepared signing key, shared out of the table so that signing does not hold the table lock.
pub fn signer(id: u64) -> Result<(Arc<dyn SigningKey>, Policy), Fail> {
    match table().get(&id) {
        Some(Obj::Signer(k, p)) => Ok((Arc::clone(k), *p)),
        _ => Err(Fail::BadHandle),
    }
}

pub fn remove_signer(id: u64) -> Result<Obj, Fail> {
    remove_if(id, |o| matches!(o, Obj::Signer(..)))
}

pub fn with_drbg<T>(id: u64, f: impl FnOnce(&mut dyn Drbg) -> Result<T, Error>) -> Result<T, Fail> {
    let mut t = table();
    match t.get_mut(&id) {
        Some(Obj::Drbg(d)) => Ok(f(&mut **d)?),
        _ => Err(Fail::BadHandle),
    }
}

/// Number of live handles (tests).
#[cfg(test)]
pub fn live() -> usize {
    table().len()
}
