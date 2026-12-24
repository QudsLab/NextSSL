//! Adapter: SAP CODVN F (PASSCODE; also the F part of CODVN G) password hash (two SHA-1 calls) -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! The salt is the SAP user name. Format: `<USER>$<40 hex characters>`. Port of src/sapG_fmt_plug.c.
//! `derive` writes the stored string itself.

use nextssl_core::{ct_eq, Error, Len, Params, PwHash, Result, Sizes};
use sha1::{Digest, Sha1};

const SALT: Len = Len::range(1, 12);
const PW_MAX: usize = 40;
const OUT: Len = Len::range(42, 53);
const BAD: Error = Error::InvalidInput("not a valid sap-codvn-f-g string");

fn hex(b: &[u8], upper: bool) -> String {
    let t: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    b.iter()
        .flat_map(|x| {
            [
                t[usize::from(x >> 4)] as char,
                t[usize::from(x & 15)] as char,
            ]
        })
        .collect()
}

const MAGIC: [u8; 160] = [
    0x91, 0xac, 0x51, 0x14, 0x9f, 0x67, 0x54, 0x43, 0x24, 0xe7, 0x3b, 0xe0, 0x28, 0x74, 0x7b, 0xc2,
    0x86, 0x33, 0x13, 0xeb, 0x5a, 0x4f, 0xcb, 0x5c, 0x08, 0x0a, 0x73, 0x37, 0x0e, 0x5d, 0x1c, 0x2f,
    0x33, 0x8f, 0xe6, 0xe5, 0xf8, 0x9b, 0xae, 0xdd, 0x16, 0xf2, 0x4b, 0x8d, 0x2c, 0xe1, 0xd4, 0xdc,
    0xb0, 0xcb, 0xdf, 0x9d, 0xd4, 0x70, 0x6d, 0x17, 0xf9, 0x4d, 0x42, 0x3f, 0x9b, 0x1b, 0x11, 0x94,
    0x9f, 0x5b, 0xc1, 0x9b, 0x06, 0x05, 0x9d, 0x03, 0x9d, 0x5e, 0x13, 0x8a, 0x1e, 0x9a, 0x6a, 0xe8,
    0xd9, 0x7c, 0x14, 0x17, 0x58, 0xc7, 0x2a, 0xf6, 0xa1, 0x99, 0x63, 0x0a, 0xd7, 0xfd, 0x70, 0xc3,
    0xf6, 0x5e, 0x74, 0x13, 0x03, 0xc9, 0x0b, 0x04, 0x26, 0x98, 0xf7, 0x26, 0x8a, 0x92, 0x93, 0x25,
    0xb0, 0xa2, 0x0d, 0x23, 0xed, 0x63, 0x79, 0x6d, 0x13, 0x32, 0xfa, 0x3c, 0x35, 0x02, 0x9a, 0xa3,
    0xb3, 0xdd, 0x8e, 0x0a, 0x24, 0xbf, 0x51, 0xc3, 0x7c, 0xcd, 0x55, 0x9f, 0x37, 0xaf, 0x94, 0x4c,
    0x29, 0x08, 0x52, 0x82, 0xb2, 0x3b, 0x4e, 0x37, 0x9f, 0x17, 0x07, 0x91, 0x11, 0x3b, 0xfd, 0xcd,
];

fn make(pw: &[u8], user: &[u8], _c: [u32; 2]) -> Result<String> {
    if !user.is_ascii() || user.contains(&b'$') {
        return Err(Error::InvalidInput(
            "the user name must be ASCII without '$'",
        ));
    }
    let user = core::str::from_utf8(user)
        .map_err(|_| BAD)?
        .to_ascii_uppercase();
    let d = Sha1::new().chain_update(pw).chain_update(&user).finalize();
    let len = 32 + d[..10].iter().map(|x| usize::from(x % 6)).sum::<usize>();
    let at = d[10..].iter().map(|x| usize::from(x % 8)).sum::<usize>();
    let h = Sha1::new()
        .chain_update(pw)
        .chain_update(&MAGIC[at..at + len])
        .chain_update(&user)
        .finalize();
    Ok(format!("{user}${}", hex(&h, true)))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    let (user, h) = s.rsplit_once('$').ok_or(BAD)?;
    if h.len() != 40 || user != user.to_ascii_uppercase() {
        return Err(BAD);
    }
    Ok((user.as_bytes().to_vec(), [0, 0]))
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
        if !phc.is_ascii() && false {
            return Err(BAD);
        }
        let (salt, c) = parse(phc)?;
        check(password, &salt)?;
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

/// Registry constructor. No parameters.
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let _ = params.validate(&[])?;
    Ok(Box::new(Impl { cost: [0, 0] }))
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 1]).is_err());
        assert!(h.hash(b"a", &[b'1'; 13]).is_err());
    }
}
