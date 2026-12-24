//! Adapter: Cryptacular `$p5k2$` password hash (PBKDF2-HMAC-SHA1, 20 bytes) -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! Format: `$p5k2$<rounds, hex>$<url-safe base64 salt>$<url-safe base64 hash>`.
//! `derive` writes the stored string itself.

use base64::Engine as _;
use nextssl_core::{ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value};
use sha1::Sha1;

const SALT: Len = Len::range(0, 64);
const PW_MAX: usize = 1024;
const OUT: Len = Len::range(37, 130);
const BAD: Error = Error::InvalidInput("not a valid cta-pbkdf2-sha1 string");

const SPECS: [ParamSpec; 1] = [ParamSpec {
    name: "rounds",
    ty: ParamType::U32,
    min: 1,
    max: 16777216,
    required: false,
    default: Some(60000),
}];

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn unb64(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

fn hexnum(s: &str) -> Option<u32> {
    if s.is_empty()
        || s.len() > 7
        || s.starts_with('0')
        || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

fn make(pw: &[u8], salt: &[u8], c: [u32; 2]) -> Result<String> {
    let mut b = [0u8; 20];
    pbkdf2::pbkdf2_hmac::<Sha1>(pw, salt, c[0], &mut b);
    let u = |b: &[u8]| b64(b).replace('+', "-").replace('/', "_");
    Ok(format!("$p5k2${:x}${}${}", c[0], u(salt), u(&b)))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    let f: Vec<&str> = s.strip_prefix("$p5k2$").ok_or(BAD)?.split('$').collect();
    let [r, salt, _] = f[..] else {
        return Err(BAD);
    };
    let salt = unb64(&salt.replace('-', "+").replace('_', "/")).ok_or(BAD)?;
    Ok((salt, [hexnum(r).ok_or(BAD)?, 0]))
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 0]).is_err());
        assert!(h.hash(b"a", &[b'1'; 65]).is_err());
    }
}
