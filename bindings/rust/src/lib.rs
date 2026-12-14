//! NextSSL (Next Superset Security Library) for Rust: an open, programmable archive of cryptographic algorithms,
//! post-quantum first.
//!
//! The crate calls the C ABI of the prebuilt NextSSL library of the same release. On first use the library is
//! downloaded from the GitHub release, checked against its SHA256SUMS and cached.
//!
//! ```no_run
//! use nextssl::{Arg, NextSsl};
//! let n = NextSsl::load()?;
//! let digest = n.hash("sha3-256", b"abc")?;
//! let keys = n.call("kem_keygen", &[Arg::from("ml-kem-768"), Arg::Null])?;
//! let (pk, sk) = (keys[0].bytes(), keys[1].bytes());
//! # let _ = (digest, pk, sk);
//! # Ok::<(), nextssl::Error>(())
//! ```
//!
//! Early development: not audited, not for production.
#![warn(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(not(target_pointer_width = "64"))]
compile_error!("nextssl: prebuilt libraries exist for 64-bit platforms only");

mod dispatch;
mod native;

use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

use zeroize::Zeroize;

const ERR_BAD_OUTPUT_LEN: i32 = 10;
/// A session step consumes its handle on the C side: 1 MiB up front, never retried.
const SESSION_OUT_CAP: usize = 1 << 20;
const NO_RETRY: [&str; 4] = [
    "root_pake_start",
    "root_pake_step",
    "root_threshold_start",
    "root_threshold_step",
];

struct Abi {
    version: &'static str,
    release_url: &'static str,
    signatures: HashMap<&'static str, Vec<&'static str>>,
}

fn abi() -> &'static Abi {
    static ABI: OnceLock<Abi> = OnceLock::new();
    ABI.get_or_init(|| {
        let mut abi = Abi {
            version: "",
            release_url: "",
            signatures: HashMap::new(),
        };
        for line in include_str!("abi.txt").lines() {
            let mut words = line.split(' ');
            match (words.next(), words.next()) {
                (Some("version"), Some(v)) => abi.version = v,
                (Some("release_url"), Some(v)) => abi.release_url = v,
                (Some("fn"), Some(name)) => {
                    abi.signatures.insert(name, words.collect());
                }
                _ => {}
            }
        }
        abi
    })
}

/// Why a call failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The C function returned this error code.
    Code(i32, String),
    /// The arguments do not fit the function.
    Argument(String),
    /// The native library could not be found, downloaded, checked or loaded.
    Library(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Code(code, text) => write!(f, "nextssl error {code}: {text}"),
            Error::Argument(text) | Error::Library(text) => write!(f, "nextssl: {text}"),
        }
    }
}

impl std::error::Error for Error {}

/// One input of [`NextSsl::call`].
#[derive(Clone, Copy)]
pub enum Arg<'a> {
    /// A null `const char *` (for example "no parameters").
    Null,
    /// A `const char *`: algorithm id, parameter string.
    Str(&'a str),
    /// A byte input.
    Bytes(&'a [u8]),
    /// A scalar.
    Int(u64),
}

impl<'a> From<&'a str> for Arg<'a> {
    fn from(v: &'a str) -> Self {
        Arg::Str(v)
    }
}

impl<'a> From<&'a [u8]> for Arg<'a> {
    fn from(v: &'a [u8]) -> Self {
        Arg::Bytes(v)
    }
}

impl From<u64> for Arg<'_> {
    fn from(v: u64) -> Self {
        Arg::Int(v)
    }
}

/// One output of [`NextSsl::call`].
#[derive(Clone, PartialEq, Eq)]
pub enum Out {
    /// A byte buffer.
    Bytes(Vec<u8>),
    /// A scalar.
    Int(u64),
}

impl Out {
    /// The bytes of a buffer output (empty for a scalar).
    pub fn bytes(&self) -> &[u8] {
        match self {
            Out::Bytes(b) => b,
            Out::Int(_) => &[],
        }
    }

    /// The value of a scalar output.
    pub fn int(&self) -> Option<u64> {
        match self {
            Out::Bytes(_) => None,
            Out::Int(v) => Some(*v),
        }
    }
}

/// Outputs can hold secret keys, so only their length is printed.
impl fmt::Debug for Out {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Out::Bytes(b) => write!(f, "Bytes({} bytes)", b.len()),
            Out::Int(_) => write!(f, "Int(..)"),
        }
    }
}

#[repr(C)]
struct In {
    ptr: *const u8,
    len: usize,
}

#[repr(C)]
struct OutBuf {
    ptr: *mut u8,
    cap: usize,
    len: usize,
}

/// One C argument and the memory it points to.
enum Slot {
    Text(CString),
    Null,
    In(Box<In>),
    Out(Box<OutBuf>, Vec<u8>),
    Word(Box<u64>, &'static str),
    Int(u64),
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Slot::Out(_, buf) = self {
            buf.zeroize();
        }
    }
}

/// A loaded NextSSL library.
pub struct NextSsl {
    lib: libloading::Library,
}

impl NextSsl {
    /// The NextSSL release of this crate.
    pub fn version() -> &'static str {
        abi().version
    }

    /// The main library of the release, downloaded and checked on first use (`NEXTSSL_LIBRARY` overrides it,
    /// `NEXTSSL_CACHE` moves the cache).
    pub fn load() -> Result<Self, Error> {
        // SAFETY: the file is the release's own library, its archive checked against SHA256SUMS, or the one the
        // user named in NEXTSSL_LIBRARY.
        unsafe { Self::open(&native::library(false)?) }
    }

    /// The library that also holds the GPL/LGPL algorithms.
    pub fn load_copyleft() -> Result<Self, Error> {
        // SAFETY: as in `load`.
        unsafe { Self::open(&native::library(true)?) }
    }

    /// A NextSSL library of your own.
    ///
    /// # Safety
    /// `path` must be a NextSSL library with the C ABI of [`NextSsl::version`]; its initialisers run.
    pub unsafe fn open(path: &Path) -> Result<Self, Error> {
        // SAFETY: the caller vouches for the library.
        let lib = unsafe { libloading::Library::new(path) };
        lib.map(|lib| Self { lib })
            .map_err(|e| Error::Library(format!("cannot load {}: {e}", path.display())))
    }

    /// Digest of `data` with a safe/standard hash algorithm.
    pub fn hash(&self, alg: &str, data: &[u8]) -> Result<Vec<u8>, Error> {
        let out = self.call("hash_with", &[alg.into(), Arg::Null, data.into()])?;
        Ok(out[0].bytes().to_vec())
    }

    /// Every algorithm of this library as JSON text, or those of one kind.
    pub fn algorithms_json(&self, kind: Option<&str>) -> Result<String, Error> {
        let out = self.call("algorithms_json", &[kind.map_or(Arg::Null, Arg::Str)])?;
        String::from_utf8(out[0].bytes().to_vec()).map_err(|e| Error::Library(e.to_string()))
    }

    fn symbol(&self, name: &str) -> Result<*const c_void, Error> {
        let symbol = format!("nextssl_{name}\0");
        // SAFETY: the symbol is only turned into an address here; the callers use it with its own signature.
        let f = unsafe { self.lib.get::<unsafe extern "C" fn()>(symbol.as_bytes()) };
        f.map(|f| *f as *const c_void)
            .map_err(|e| Error::Library(format!("this library has no nextssl_{name}: {e}")))
    }

    /// Call `nextssl_<name>` with the inputs in signature order (without the outputs). Returns the outputs in
    /// signature order.
    pub fn call(&self, name: &str, args: &[Arg<'_>]) -> Result<Vec<Out>, Error> {
        let codes = abi()
            .signatures
            .get(name)
            .ok_or_else(|| Error::Argument(format!("unknown function nextssl_{name}")))?;
        let inputs = codes
            .iter()
            .filter(|c| !matches!(**c, "O" | "P64" | "P32" | "PZ"))
            .count();
        if inputs != args.len() {
            return Err(Error::Argument(format!(
                "nextssl_{name}: {} argument(s) given, {inputs} expected",
                args.len()
            )));
        }
        let shape: String = codes.iter().map(|c| class(c)).collect();
        let f = self.symbol(name)?;
        let mut caps: Option<Vec<usize>> = None;
        loop {
            let mut slots = build(name, codes, args, caps.as_deref())?;
            let raw: Vec<u64> = slots.iter_mut().map(address).collect();
            // SAFETY: `shape` is the generated shape of nextssl_<name>, and `raw` points into `slots`, which live
            // until after the call.
            let rc = unsafe { dispatch::invoke(f, &shape, &raw) };
            let rc = rc.ok_or_else(|| Error::Argument(format!("nextssl_{name}: no call table for {shape}")))?;
            if name == "abi_version" {
                return Ok(vec![Out::Int(u64::from(rc as u32))]);
            }
            if rc == 0 {
                return slots.iter().filter_map(|s| output(name, s)).collect();
            }
            if rc != ERR_BAD_OUTPUT_LEN || caps.is_some() || NO_RETRY.contains(&name) {
                return Err(Error::Code(rc, self.message(rc)));
            }
            caps = Some(
                slots
                    .iter()
                    .filter_map(|s| match s {
                        Slot::Out(o, _) => Some(o.len.max(o.cap)),
                        _ => None,
                    })
                    .collect(),
            );
        }
    }

    fn message(&self, code: i32) -> String {
        let Ok(f) = self.symbol("error_message") else {
            return "unknown".into();
        };
        // SAFETY: nextssl_error_message takes an int32_t and returns a static NUL-terminated string or null.
        unsafe {
            let f: unsafe extern "C" fn(i32) -> *const c_char = std::mem::transmute(f);
            let text = f(code);
            if text.is_null() {
                "unknown".into()
            } else {
                CStr::from_ptr(text).to_string_lossy().into_owned()
            }
        }
    }
}

fn class(code: &str) -> char {
    match code {
        "U64" | "Z" => 'L',
        "U32" => 'W',
        "U16" => 'H',
        _ => 'P',
    }
}

fn build(name: &str, codes: &[&'static str], args: &[Arg<'_>], caps: Option<&[usize]>) -> Result<Vec<Slot>, Error> {
    let bad = |what: &str| Error::Argument(format!("nextssl_{name}: {what}"));
    let mut args = args.iter();
    let mut buffers = 0;
    let mut slots = Vec::with_capacity(codes.len());
    for &code in codes {
        slots.push(match code {
            "O" => {
                let cap = caps.map_or(
                    if NO_RETRY.contains(&name) {
                        SESSION_OUT_CAP
                    } else {
                        4096
                    },
                    |c| c[buffers],
                );
                buffers += 1;
                let mut buf = vec![0u8; cap.max(1)];
                let ptr = buf.as_mut_ptr();
                Slot::Out(Box::new(OutBuf { ptr, cap, len: 0 }), buf)
            }
            "P64" | "P32" | "PZ" => Slot::Word(Box::new(0), code),
            _ => {
                let arg = args.next().ok_or_else(|| bad("an argument is missing"))?;
                match (code, *arg) {
                    ("S", Arg::Null) => Slot::Null,
                    ("S", Arg::Str(s)) => {
                        Slot::Text(CString::new(s).map_err(|_| bad("a string argument contains a NUL byte"))?)
                    }
                    ("S", _) => return Err(bad("Arg::Str or Arg::Null expected")),
                    ("I", Arg::Bytes(b)) if !b.is_empty() => Slot::In(Box::new(In {
                        ptr: b.as_ptr(),
                        len: b.len(),
                    })),
                    ("I", Arg::Null | Arg::Bytes(_)) => Slot::In(Box::new(In {
                        ptr: std::ptr::null(),
                        len: 0,
                    })),
                    ("I", _) => return Err(bad("Arg::Bytes expected")),
                    ("U32", Arg::Int(v)) if v > u64::from(u32::MAX) => return Err(bad("a scalar is out of range")),
                    ("U16", Arg::Int(v)) if v > u64::from(u16::MAX) => return Err(bad("a scalar is out of range")),
                    (_, Arg::Int(v)) => Slot::Int(v),
                    _ => return Err(bad("Arg::Int expected")),
                }
            }
        });
    }
    Ok(slots)
}

/// The argument as the C function gets it: a pointer into the slot, or the scalar.
fn address(slot: &mut Slot) -> u64 {
    match slot {
        Slot::Null => 0,
        Slot::Text(s) => s.as_ptr().expose_provenance() as u64,
        Slot::In(i) => (&raw const **i).expose_provenance() as u64,
        Slot::Out(o, _) => (&raw mut **o).expose_provenance() as u64,
        Slot::Word(w, _) => (&raw mut **w).expose_provenance() as u64,
        Slot::Int(v) => *v,
    }
}

fn output(name: &str, slot: &Slot) -> Option<Result<Out, Error>> {
    match slot {
        Slot::Out(o, buf) => Some(match buf.get(..o.len) {
            Some(b) => Ok(Out::Bytes(b.to_vec())),
            None => Err(Error::Library(format!(
                "nextssl_{name} reported more output than its buffer holds"
            ))),
        }),
        // All supported platforms are little-endian: a 32-bit value is in the low half.
        Slot::Word(w, "P32") => Some(Ok(Out::Int(**w & 0xffff_ffff))),
        Slot::Word(w, _) => Some(Ok(Out::Int(**w))),
        _ => None,
    }
}
