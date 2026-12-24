//! Adapter: SCRAM salted password set `$scram$` (RFC 5802 SaltedPassword for SHA-1, SHA-256 and SHA-512, passlib format) -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! Format: `$scram$<rounds>$<salt>$sha-1=..,sha-256=..,sha-512=..` with base64 without padding and `.` for `+`.
//! Password: printable ASCII only, where SASLprep changes nothing; other passwords are refused, not silently mapped.
//! `derive` writes the stored string itself.

use base64::Engine as _;
use nextssl_core::{ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

const SALT: Len = Len::range(8, 64);
const PW_MAX: usize = 1024;
const OUT: Len = Len::range(180, 290);
const BAD: Error = Error::InvalidInput("not a valid scram-hash string");

const SPECS: [ParamSpec; 1] = [ParamSpec {
    name: "rounds",
    ty: ParamType::U32,
    min: 1,
    max: 16777216,
    required: false,
    default: Some(100000),
}];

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

fn ab64(b: &[u8]) -> String {
    b64(b).trim_end_matches('=').replace('+', ".")
}

fn make(pw: &[u8], salt: &[u8], c: [u32; 2]) -> Result<String> {
    if !pw.iter().all(|x| (0x20..0x7f).contains(x)) {
        return Err(Error::InvalidInput(
            "only printable ASCII: SASLprep is not applied here",
        ));
    }
    let (mut a, mut b, mut d) = ([0u8; 20], [0u8; 32], [0u8; 64]);
    pbkdf2::pbkdf2_hmac::<Sha1>(pw, salt, c[0], &mut a);
    pbkdf2::pbkdf2_hmac::<Sha256>(pw, salt, c[0], &mut b);
    pbkdf2::pbkdf2_hmac::<Sha512>(pw, salt, c[0], &mut d);
    Ok(format!(
        "$scram${}${}$sha-1={},sha-256={},sha-512={}",
        c[0],
        ab64(salt),
        ab64(&a),
        ab64(&b),
        ab64(&d)
    ))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    let f: Vec<&str> = s.strip_prefix("$scram$").ok_or(BAD)?.split('$').collect();
    let [r, salt, _] = f[..] else {
        return Err(BAD);
    };
    let mut t = salt.replace('.', "+");
    while t.len() % 4 != 0 {
        t.push('=');
    }
    Ok((unb64(&t).ok_or(BAD)?, [num(r).ok_or(BAD)?, 0]))
}

fn check(pw: &[u8], salt: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", pw.len())?;
    SALT.check("salt", salt.len())?;
    if pw.contains(&0) {
        return Err(Error::InvalidInput(
            "the password must not contain a zero byte",
        ));
    }
    Ok(())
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
    Ok(Box::new(Impl { cost: [c0, 0] }))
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 8]).is_err());
        assert!(h.hash(b"a", &[b'1'; 65]).is_err());
    }
}
