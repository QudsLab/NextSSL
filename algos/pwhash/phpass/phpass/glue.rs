//! Adapter: phpass portable hash `crypt_private` (verbatim C, symbols renamed `nextssl__phpass__*`) -> nextssl `PwHash`.
//! Generated wiring, no crypto logic. LEGACY (iterated MD5). The hash string is the phpass `$P$` form (34 characters),
//! not a PHC string. Salt: 6 bytes. Password: 0..=1024 bytes without zero bytes (the upstream takes a C string).
//! `derive` writes the 34-character hash string. Parameter `cost` = log2 of the MD5 iterations, 7..=24.

extern crate nextssl_ossl_min as _;
use nextssl_core::{
    ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value, Zeroizing,
};

const SALT: usize = 6;
const OUT: usize = 34;
const PW_MAX: usize = 1024;
const COST_MIN: u32 = 7;
const COST_MAX: u32 = 24;
const COST_DEF: u32 = 13;

const SPECS: [ParamSpec; 1] = [ParamSpec {
    name: "cost",
    ty: ParamType::U32,
    min: COST_MIN as u64,
    max: COST_MAX as u64,
    required: false,
    default: Some(COST_DEF as u64),
}];

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__phpass__shim_hash"]
        pub fn hash(pw: *const u8, len: usize, salt: *const u8, cost: c_int, out: *mut u8)
            -> c_int;
        #[link_name = "nextssl__phpass__shim_rehash"]
        pub fn rehash(pw: *const u8, len: usize, expected: *const u8, out: *mut u8) -> c_int;
        #[link_name = "nextssl__phpass__shim_cost"]
        pub fn cost(hash: *const u8) -> c_int;
    }
}

/// The upstream returns a pointer to a static buffer: every call runs under this lock.
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn check_password(pw: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", pw.len())?;
    if pw.contains(&0) {
        return Err(Error::InvalidInput(
            "the password must not contain a zero byte",
        ));
    }
    Ok(())
}

struct Impl {
    cost: u32,
}

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(Len::fixed(SALT)),
            out: Some(Len::fixed(OUT)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        let mut out = [0u8; OUT];
        self.derive(password, salt, &mut out)?;
        String::from_utf8(out.to_vec()).map_err(|_| Error::Backend("phpass output"))
    }

    #[allow(unsafe_code)]
    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        check_password(password)?;
        let h = phc.as_bytes();
        if h.len() != OUT || !h.starts_with(b"$P$") || !h.is_ascii() || h.contains(&0) {
            return Err(Error::InvalidInput("not a phpass hash string"));
        }
        // SAFETY: h has OUT bytes (checked); only its fourth one is read.
        let cost = unsafe { ffi::cost(h.as_ptr()) };
        // bounds the work a hostile string can demand, before any hashing
        if !u32::try_from(cost).is_ok_and(|c| (COST_MIN..=COST_MAX).contains(&c)) {
            return Err(Error::ParamOutOfRange("cost"));
        }
        let mut out = Zeroizing::new([0u8; OUT]);
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: password is read for its length, h has OUT bytes, out holds the OUT bytes written.
        let rc = unsafe {
            ffi::rehash(
                password.as_ptr(),
                password.len(),
                h.as_ptr(),
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::InvalidInput("not a phpass hash string"));
        }
        Ok(ct_eq(&out[..], h))
    }

    #[allow(unsafe_code)]
    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
        check_password(password)?;
        Len::fixed(SALT).check("salt", salt.len())?;
        Len::fixed(OUT).check("out", out.len())?;
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: password is read for its length, salt has SALT bytes and out OUT bytes (checked).
        let rc = unsafe {
            ffi::hash(
                password.as_ptr(),
                password.len(),
                salt.as_ptr(),
                self.cost as core::ffi::c_int,
                out.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("phpass failed"));
        }
        Ok(())
    }
}

/// Registry constructor. Optional parameter `cost`.
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let v = params.validate(&SPECS)?;
    let cost = match v.get("cost") {
        Some(Value::U32(c)) => *c,
        _ => return Err(Error::ParamType("cost")),
    };
    Ok(Box::new(Impl { cost }))
}
