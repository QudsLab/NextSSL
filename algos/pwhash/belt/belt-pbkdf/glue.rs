//! Adapter: bee2 beltPBKDF2 (verbatim C, symbols renamed) -> nextssl `PwHash`.
//! PBKDF2 (PKCS#5) with HMAC[belt-hash] per STB 34.101.45 annex Y; output fixed 32 bytes.
//! Generated wiring, no crypto logic. Tier `unverified`: root API only. UNTESTED (not yet compiled).
//! Policy (DoS guard, applied in `new`, `derive` and to a PHC string read by `verify`, before any work):
//! `iterations` 1..=1000000, salt 0..=64 bytes, password 0..=1024 bytes, output 32 bytes.
//! PHC form: `$belt-pbkdf$i=<n>$<salt>$<hash>` (NextSSL framing, strict parser in `nextssl_core::phc`).

use core::ffi::{c_char, c_int, CStr};
use nextssl_core::phc::{self, PhcParam, PhcSpec};
use nextssl_core::{
    ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value, Zeroizing,
};

const SALT_MIN: usize = 0;
const SALT_MAX: usize = 64;
const PW_MAX: usize = 1024;
const OUT_MIN: usize = 32;
const OUT_MAX: usize = 32;
const OUT_DEF: u32 = 32;

/// (PHC name, param name, min, max, default); the iteration count is always the last entry.
const P: &[(&str, &str, u32, u32, u32)] = &[("i", "iterations", 1, 1000000, 10000)];

/// Botan family spec per value of the first parameter (`None` = single fixed spec).
fn spec_for(v: &[u32]) -> &'static CStr {
    let _ = v;
    c"belt-pbkdf"
}

const PHC: PhcSpec = PhcSpec {
    id: "belt-pbkdf",
    version: None,
    params: &[PhcParam {
        name: "i",
        min: 1,
        max: 1000000,
    }],
    salt: Len::range(SALT_MIN, SALT_MAX),
    hash: Len::range(OUT_MIN, OUT_MAX),
};

const SPECS: [ParamSpec; 2] = [
    spec("iterations", 1, 1000000, 10000),
    spec("out_len", OUT_MIN as u32, OUT_MAX as u32, OUT_DEF),
];

const fn spec(name: &'static str, min: u32, max: u32, default: u32) -> ParamSpec {
    ParamSpec {
        name,
        ty: ParamType::U32,
        min: min as u64,
        max: max as u64,
        required: false,
        default: Some(default as u64),
    }
}

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__belt_pbkdf__pwhash"]
        #[allow(clippy::too_many_arguments)]
        fn pwhash(
            spec: *const c_char,
            iterations: usize,
            out: *mut u8,
            outlen: usize,
            pw: *const u8,
            pwlen: usize,
            salt: *const u8,
            saltlen: usize,
        ) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn run(
        spec: &CStr,
        iterations: u32,
        pw: &[u8],
        salt: &[u8],
        out: &mut [u8],
    ) -> bool {
        // SAFETY: `spec` is a NUL-terminated static string; every other pointer comes from a valid slice and is
        // read/written only for the length passed with it; the callee keeps no pointer and catches every C++ exception.
        // Work is bounded by the policy checked by the callers (iteration count, lengths).
        let rc = unsafe {
            pwhash(
                spec.as_ptr(),
                iterations as usize,
                out.as_mut_ptr(),
                out.len(),
                pw.as_ptr(),
                pw.len(),
                salt.as_ptr(),
                salt.len(),
            )
        };
        rc == 0
    }
}

fn check_params(v: &[u32]) -> Result<()> {
    for (i, (_, name, min, max, _)) in P.iter().enumerate() {
        if !(*min..=*max).contains(&v[i]) {
            return Err(Error::ParamOutOfRange(name));
        }
    }
    Ok(())
}

fn check_lens(pw: &[u8], salt: &[u8], out: usize) -> Result<()> {
    Len::range(0, PW_MAX).check("password", pw.len())?;
    Len::range(SALT_MIN, SALT_MAX).check("salt", salt.len())?;
    Len::range(OUT_MIN, OUT_MAX).check("out", out)
}

fn run(v: &[u32], pw: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
    let iters = v[P.len() - 1];
    if ffi::run(spec_for(v), iters, pw, salt, out) {
        Ok(())
    } else {
        out.fill(0);
        Err(Error::Backend("belt-pbkdf"))
    }
}

struct Impl {
    v: Vec<u32>,
    out_len: usize,
}

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(Len::range(SALT_MIN, SALT_MAX)),
            out: Some(Len::range(OUT_MIN, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        let mut out = Zeroizing::new(vec![0u8; self.out_len]);
        self.derive(password, salt, &mut out)?;
        phc::write(&PHC, &self.v, salt, &out)
    }

    fn verify(&self, password: &[u8], phc_str: &str) -> Result<bool> {
        let p = phc::parse(phc_str, &PHC)?;
        check_params(&p.params)?;
        check_lens(password, &p.salt, p.hash.len())?;
        let mut mine = Zeroizing::new(vec![0u8; p.hash.len()]);
        run(&p.params, password, &p.salt, &mut mine)?;
        Ok(ct_eq(&mine, &p.hash))
    }

    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
        check_lens(password, salt, out.len())?;
        run(&self.v, password, salt, out)
    }
}

fn get(params: &Params, name: &'static str) -> Result<u32> {
    match params.get(name) {
        Some(Value::U32(v)) => Ok(*v),
        _ => Err(Error::ParamType(name)),
    }
}

/// Registry constructor. Parameters (all `u32`; defaults and ranges in `algo.toml`): `iterations`, `out_len`.
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let p = params.validate(&SPECS)?;
    let mut v = Vec::with_capacity(P.len());
    for (_, name, _, _, _) in P {
        v.push(get(&p, name)?);
    }
    check_params(&v)?;
    let out_len = get(&p, "out_len")? as usize;
    Len::range(OUT_MIN, OUT_MAX).check("out", out_len)?;
    Ok(Box::new(Impl { v, out_len }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_limits() {
        let h = new(&Params::new()).unwrap();
        let salt = [7u8; 16];
        let phc = h.hash(b"password", &salt).unwrap();
        assert!(phc.starts_with("$belt-pbkdf$"));
        assert!(h.verify(b"password", &phc).unwrap());
        assert!(!h.verify(b"passwore", &phc).unwrap());
        let mut big = vec![0u8; OUT_MAX + 1];
        assert!(h.derive(b"pw", &salt, &mut big).is_err());
        assert!(h.verify(b"pw", "$belt-pbkdf$x$y$z").is_err());
    }
}
