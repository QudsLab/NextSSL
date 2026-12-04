//! Adapter: bcrypt `$2x$`, Openwall crypt_blowfish 1.3 (verbatim C, symbols renamed `nextssl__bcrypt_2x__*`) ->
//! nextssl `PwHash`. `$2x$` reproduces the pre-2011 sign-extension bug for bytes >= 0x80: BROKEN, root only, kept
//! to check old hashes. Cost 4..=16 (default 12), salt exactly 16 bytes, password 0..=71 bytes without NUL (never
//! truncated). Raw output is the 23-byte hash; `hash` writes and `verify` accepts only `$2x$`.

use nextssl_core::{
    ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value, Zeroizing,
};

const COST_MIN: u32 = 4;
const COST_MAX: u32 = 16;
const PW_MAX: usize = 71;
const SALT_LEN: usize = 16;
const OUT_LEN: usize = 23;
const MCF_LEN: usize = 60;

const SPECS: [ParamSpec; 1] = [ParamSpec {
    name: "cost",
    ty: ParamType::U32,
    min: COST_MIN as u64,
    max: COST_MAX as u64,
    required: false,
    default: Some(12),
}];

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_char, c_int, c_uint};
    extern "C" {
        #[link_name = "nextssl__bcrypt_2x__ns_bcrypt_2x"]
        pub fn bcrypt_2x(
            key: *const c_char,
            cost: c_uint,
            salt: *const u8,
            mcf: *mut u8,
            raw: *mut u8,
        ) -> c_int;
    }
}

/// (MCF string bytes, raw 23-byte hash).
fn run(
    password: &[u8],
    cost: u32,
    salt: &[u8; SALT_LEN],
) -> Result<([u8; MCF_LEN], Zeroizing<Vec<u8>>)> {
    let mut key = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    key.extend_from_slice(password);
    key.push(0);
    let mut mcf = [0u8; MCF_LEN + 1];
    let mut raw = Zeroizing::new(vec![0u8; OUT_LEN]);
    // SAFETY: `key` is NUL-terminated and free of interior NULs (checked by the caller), `salt` is 16 bytes, `mcf` has
    // MCF_LEN + 1 and `raw` OUT_LEN writable bytes; the C code keeps no pointer and has no global mutable state.
    #[allow(unsafe_code)]
    let rc = unsafe {
        ffi::bcrypt_2x(
            key.as_ptr().cast(),
            cost,
            salt.as_ptr(),
            mcf.as_mut_ptr(),
            raw.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(Error::Backend("bcrypt failed"));
    }
    let mut s = [0u8; MCF_LEN];
    s.copy_from_slice(&mcf[..MCF_LEN]);
    Ok((s, raw))
}

fn check_password(password: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", password.len())?;
    if password.contains(&0) {
        return Err(Error::InvalidInput(
            "bcrypt password must not contain a NUL byte",
        ));
    }
    Ok(())
}

fn salt_array(salt: &[u8]) -> Result<[u8; SALT_LEN]> {
    Len::fixed(SALT_LEN).check("salt", salt.len())?;
    let mut s = [0u8; SALT_LEN];
    s.copy_from_slice(salt);
    Ok(s)
}

/// The 16 salt bytes encoded in a `$2x$` string (bcrypt base64, alphabet `./A-Za-z0-9`).
fn salt_of(chars: &[u8]) -> Result<[u8; SALT_LEN]> {
    let mut out = [0u8; SALT_LEN];
    let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
    for c in chars {
        let v = match c {
            b'.' => 0,
            b'/' => 1,
            b'A'..=b'Z' => c - b'A' + 2,
            b'a'..=b'z' => c - b'a' + 28,
            b'0'..=b'9' => c - b'0' + 54,
            _ => return Err(Error::InvalidInput("malformed bcrypt string")),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 && n < SALT_LEN {
            bits -= 8;
            out[n] = (acc >> bits) as u8;
            n += 1;
        }
    }
    if n != SALT_LEN {
        return Err(Error::InvalidInput("malformed bcrypt string"));
    }
    Ok(out)
}

struct Impl {
    cost: u32,
}

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(Len::fixed(SALT_LEN)),
            out: Some(Len::fixed(OUT_LEN)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        check_password(password)?;
        let salt = salt_array(salt)?;
        let (mcf, _) = run(password, self.cost, &salt)?;
        String::from_utf8(mcf.to_vec()).map_err(|_| Error::Backend("bcrypt output"))
    }

    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        check_password(password)?;
        let b = phc.as_bytes();
        if b.len() != MCF_LEN || !phc.starts_with("$2x$") || b[6] != b'$' {
            return Err(Error::InvalidInput("malformed bcrypt string"));
        }
        if !b[4].is_ascii_digit() || !b[5].is_ascii_digit() {
            return Err(Error::InvalidInput("malformed bcrypt cost"));
        }
        let cost = u32::from(b[4] - b'0') * 10 + u32::from(b[5] - b'0');
        if !(COST_MIN..=COST_MAX).contains(&cost) {
            return Err(Error::ParamOutOfRange("cost"));
        }
        if !b[7..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'/')
        {
            return Err(Error::InvalidInput("malformed bcrypt string"));
        }
        let salt = salt_of(&b[7..29])?;
        let (mcf, _) = run(password, cost, &salt)?;
        // The salt characters are re-encoded by the library, so only the 31 hash characters are compared.
        Ok(ct_eq(&mcf[29..], &b[29..]))
    }

    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
        check_password(password)?;
        let salt = salt_array(salt)?;
        Len::fixed(OUT_LEN).check("out", out.len())?;
        let (_, raw) = run(password, self.cost, &salt)?;
        out.copy_from_slice(&raw);
        Ok(())
    }
}

/// Registry constructor. Parameter: `cost` (`u32`, 4..=16, default 12).
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let v = params.validate(&SPECS)?;
    match v.get("cost") {
        Some(Value::U32(c)) => Ok(Box::new(Impl { cost: *c })),
        _ => Err(Error::ParamType("cost")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("kat/kat.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len() / 2)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
                .collect()
        };
        let mut ran = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let s = |k: &str| v[k].as_str().unwrap();
            let cost = u32::try_from(v["cost"].as_u64().unwrap()).unwrap();
            let h = new(&Params::new().with("cost", Value::U32(cost))).unwrap();
            let (pw, salt) = (unhex(s("password_hex")), unhex(s("salt_hex")));
            let mut out = [0u8; OUT_LEN];
            h.derive(&pw, &salt, &mut out).unwrap();
            assert_eq!(out.to_vec(), unhex(s("out_hex")), "{}", s("id"));
            assert!(h.verify(&pw, s("mcf")).unwrap(), "{}", s("id"));
            ran += 1;
        }
        assert!(ran >= 6, "too few vectors ran: {ran}");
    }

    #[test]
    fn upstream_vector_and_limits() {
        let h = new(&Params::new().with("cost", Value::U32(5))).unwrap();
        let mcf = "$2x$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e";
        assert!(h.verify(b"\xa3", mcf).unwrap());
        assert!(!h.verify(b"pw", mcf).unwrap());
        assert!(h.verify(b"pw", &mcf.replace("$2x$", "$2b$")).is_err());
        assert!(h.verify(b"a\0b", mcf).is_err());
        assert!(h.hash(&[1u8; 72], &[0u8; 16]).is_err());
        assert!(h.hash(b"pw", &[0u8; 15]).is_err());
        assert!(h.derive(b"pw", &[0u8; 16], &mut [0u8; 24]).is_err());
    }
}
