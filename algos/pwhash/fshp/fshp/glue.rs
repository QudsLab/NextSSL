//! Adapter: Fairly Secure Hashed Password `{FSHPv|s|r}` (salted iterated SHA-1/256/384/512) -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! Format: `{FSHP<variant>|<salt length>|<rounds>}` + base64(salt || hash); variant 0-3 = SHA-1, SHA-256, SHA-384, SHA-512.
//! `derive` writes the stored string itself.

use base64::Engine as _;
use nextssl_core::{ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

const SALT: Len = Len::range(0, 64);
const PW_MAX: usize = 1024;
const OUT: Len = Len::range(40, 200);
const BAD: Error = Error::InvalidInput("not a valid fshp string");

const SPECS: [ParamSpec; 2] = [
    ParamSpec {
        name: "rounds",
        ty: ParamType::U32,
        min: 1,
        max: 16777216,
        required: false,
        default: Some(480000),
    },
    ParamSpec {
        name: "variant",
        ty: ParamType::U32,
        min: 0,
        max: 3,
        required: false,
        default: Some(1),
    },
];

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn unb64(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

/// Decimal number without sign or leading zeros.
fn num(s: &str) -> Option<u32> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

fn iterate<D: Digest>(pw: &[u8], salt: &[u8], rounds: u32) -> Vec<u8> {
    let mut h = D::new().chain_update(salt).chain_update(pw).finalize();
    for _ in 1..rounds {
        h = D::digest(&h);
    }
    h.to_vec()
}

/// `c` = rounds, variant.
fn make(pw: &[u8], salt: &[u8], c: [u32; 2]) -> Result<String> {
    let h = match c[1] {
        0 => iterate::<Sha1>(pw, salt, c[0]),
        1 => iterate::<Sha256>(pw, salt, c[0]),
        2 => iterate::<Sha384>(pw, salt, c[0]),
        _ => iterate::<Sha512>(pw, salt, c[0]),
    };
    let b = [salt, &h[..]].concat();
    Ok(format!(
        "{{FSHP{}|{}|{}}}{}",
        c[1],
        salt.len(),
        c[0],
        b64(&b)
    ))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    let (cfg, data) = s
        .strip_prefix("{FSHP")
        .and_then(|r| r.split_once('}'))
        .ok_or(BAD)?;
    let f: Vec<&str> = cfg.split('|').collect();
    let [v, n, r] = f[..] else {
        return Err(BAD);
    };
    let (v, n, r) = (
        num(v).ok_or(BAD)?,
        num(n).ok_or(BAD)? as usize,
        num(r).ok_or(BAD)?,
    );
    let b = unb64(data).ok_or(BAD)?;
    let size = *[20usize, 32, 48, 64].get(v as usize).ok_or(BAD)?;
    if n > SALT.max() || b.len() != n + size {
        return Err(BAD);
    }
    Ok((b[..n].to_vec(), [r, v]))
}

fn check(pw: &[u8], salt: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", pw.len())?;
    SALT.check("salt", salt.len())
}

struct Impl {
    cost: [u32; 2],
}

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(SALT),
            out: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        check(password, salt)?;
        make(password, salt, self.cost)
    }

    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        if !phc.is_ascii() && true {
            return Err(BAD);
        }
        let (salt, c) = parse(phc)?;
        check(password, &salt)?;
        Len::range(1, 16777216).check("rounds", c[0] as usize)?;
        Len::range(0, 3).check("variant", c[1] as usize)?;
        let mine = make(password, &salt, c)?;
        Ok(ct_eq(mine.as_bytes(), phc.as_bytes()))
    }

    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
        let s = self.hash(password, salt)?;
        if out.len() != s.len() {
            return Err(Error::BadOutputLen {
                expected: s.len(),
                got: out.len(),
            });
        }
        out.copy_from_slice(s.as_bytes());
        Ok(())
    }
}

/// Registry constructor.
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let v = params.validate(&SPECS)?;
    let c0 = match v.get("rounds") {
        Some(Value::U32(c)) => *c,
        _ => return Err(Error::ParamType("rounds")),
    };
    let c1 = match v.get("variant") {
        Some(Value::U32(c)) => *c,
        _ => return Err(Error::ParamType("variant")),
    };
    Ok(Box::new(Impl { cost: [c0, c1] }))
}

#[cfg(test)]
mod kat {
    use super::*;

    fn bytes(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let (pw, salt) = (bytes(&v["password_hex"]), bytes(&v["salt_hex"]));
            let phc = v["phc"].as_str().unwrap();
            let c: Vec<u32> = v["cost"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_u64().unwrap() as u32)
                .collect();
            let h = Impl { cost: [c[0], c[1]] };
            if v["verify_only"].as_bool() != Some(true) {
                assert_eq!(h.hash(&pw, &salt).unwrap(), phc, "{id}: hash");
                let mut out = vec![0u8; phc.len()];
                h.derive(&pw, &salt, &mut out).unwrap();
                assert_eq!(out, phc.as_bytes(), "{id}: derive");
            }
            let h = new(&Params::new()).unwrap();
            assert_eq!(h.verify(&pw, phc), Ok(true), "{id}: verify");
            assert_eq!(h.verify(b"wrong!", phc), Ok(false), "{id}: wrong password");
        }
    }

    #[test]
    fn refuses_bad_input() {
        let h = new(&Params::new()).unwrap();
        for s in ["", "$", "x$y", "$$$$", "\u{e9}"] {
            assert!(h.verify(b"a", s).is_err(), "{s}");
        }
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 0]).is_err());
        assert!(h.hash(b"a", &[b'1'; 65]).is_err());
    }
}
