//! Adapter: Lotus Notes/Domino 6 "more secure" HTTP password `(G...)` -> nextssl `PwHash`. Composition of published primitives in Rust.
//!
//! Format: `(G` + 19 characters + `)`: salt 5 bytes and the start of the second digest. Domino stores a value of its own in the last
//! character, so `verify` compares the 18 characters before it.
//! `derive` writes the stored string itself.

use nextssl_core::{ct_eq, Error, Len, Params, PwHash, Result, Sizes};

const SALT: Len = Len::fixed(5);
const PW_MAX: usize = 64;
const OUT: Len = Len::fixed(22);
const BAD: Error = Error::InvalidInput("not a valid lotus-domino-6 string");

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

const MAGIC: [u8; 256] = [
    0xbd, 0x56, 0xea, 0xf2, 0xa2, 0xf1, 0xac, 0x2a, 0xb0, 0x93, 0xd1, 0x9c, 0x1b, 0x33, 0xfd, 0xd0,
    0x30, 0x04, 0xb6, 0xdc, 0x7d, 0xdf, 0x32, 0x4b, 0xf7, 0xcb, 0x45, 0x9b, 0x31, 0xbb, 0x21, 0x5a,
    0x41, 0x9f, 0xe1, 0xd9, 0x4a, 0x4d, 0x9e, 0xda, 0xa0, 0x68, 0x2c, 0xc3, 0x27, 0x5f, 0x80, 0x36,
    0x3e, 0xee, 0xfb, 0x95, 0x1a, 0xfe, 0xce, 0xa8, 0x34, 0xa9, 0x13, 0xf0, 0xa6, 0x3f, 0xd8, 0x0c,
    0x78, 0x24, 0xaf, 0x23, 0x52, 0xc1, 0x67, 0x17, 0xf5, 0x66, 0x90, 0xe7, 0xe8, 0x07, 0xb8, 0x60,
    0x48, 0xe6, 0x1e, 0x53, 0xf3, 0x92, 0xa4, 0x72, 0x8c, 0x08, 0x15, 0x6e, 0x86, 0x00, 0x84, 0xfa,
    0xf4, 0x7f, 0x8a, 0x42, 0x19, 0xf6, 0xdb, 0xcd, 0x14, 0x8d, 0x50, 0x12, 0xba, 0x3c, 0x06, 0x4e,
    0xec, 0xb3, 0x35, 0x11, 0xa1, 0x88, 0x8e, 0x2b, 0x94, 0x99, 0xb7, 0x71, 0x74, 0xd3, 0xe4, 0xbf,
    0x3a, 0xde, 0x96, 0x0e, 0xbc, 0x0a, 0xed, 0x77, 0xfc, 0x37, 0x6b, 0x03, 0x79, 0x89, 0x62, 0xc6,
    0xd7, 0xc0, 0xd2, 0x7c, 0x6a, 0x8b, 0x22, 0xa3, 0x5b, 0x05, 0x5d, 0x02, 0x75, 0xd5, 0x61, 0xe3,
    0x18, 0x8f, 0x55, 0x51, 0xad, 0x1f, 0x0b, 0x5e, 0x85, 0xe5, 0xc2, 0x57, 0x63, 0xca, 0x3d, 0x6c,
    0xb4, 0xc5, 0xcc, 0x70, 0xb2, 0x91, 0x59, 0x0d, 0x47, 0x20, 0xc8, 0x4f, 0x58, 0xe0, 0x01, 0xe2,
    0x16, 0x38, 0xc4, 0x6f, 0x3b, 0x0f, 0x65, 0x46, 0xbe, 0x7e, 0x2d, 0x7b, 0x82, 0xf9, 0x40, 0xb5,
    0x1d, 0x73, 0xf8, 0xeb, 0x26, 0xc7, 0x87, 0x97, 0x25, 0x54, 0xb1, 0x28, 0xaa, 0x98, 0x9d, 0xa5,
    0x64, 0x6d, 0x7a, 0xd4, 0x10, 0x81, 0x44, 0xef, 0x49, 0xd6, 0xae, 0x2e, 0xdd, 0x76, 0x5c, 0x2f,
    0xa7, 0x1c, 0xc9, 0x09, 0x69, 0x9a, 0x83, 0xcf, 0x29, 0x39, 0xb9, 0xe9, 0x4c, 0xff, 0x43, 0xab,
];

/// lotus_mix() of John the Ripper: 18 passes over the 48-byte working matrix.
fn mix(m: &mut [u8; 48]) {
    let mut t = 0u8;
    for _ in 0..18 {
        for (x, j) in m.iter_mut().zip((1..=48u8).rev()) {
            *x ^= MAGIC[usize::from(j.wrapping_add(t))];
            t = *x;
        }
    }
}

fn absorb(state: &mut [u8; 16], block: &[u8; 16]) {
    let mut m = [0u8; 48];
    m[..16].copy_from_slice(state);
    m[16..32].copy_from_slice(block);
    for i in 0..16 {
        m[32 + i] = state[i] ^ block[i];
    }
    mix(&mut m);
    state.copy_from_slice(&m[..16]);
}

/// The Lotus digest: MD2 structure (checksum block at the end) with the Lotus table.
fn digest(msg: &[u8]) -> [u8; 16] {
    let (mut state, mut sum) = ([0u8; 16], [0u8; 16]);
    let full = msg.len().saturating_sub(1) / 16;
    for i in 0..=full {
        let part = &msg[16 * i..msg.len().min(16 * i + 16)];
        let mut b = [(16 - part.len()) as u8; 16];
        b[..part.len()].copy_from_slice(part);
        absorb(&mut state, &b);
        let mut t = sum[15];
        for (s, x) in sum.iter_mut().zip(b) {
            *s ^= MAGIC[usize::from(t ^ x)];
            t = *s;
        }
    }
    absorb(&mut state, &sum);
    state
}

const L64: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/";

/// 15 bytes -> the first 19 of 20 characters.
fn encode(b: &[u8; 15]) -> String {
    b.chunks(3)
        .flat_map(|c| {
            let v = c.iter().fold(0u32, |v, x| v << 8 | u32::from(*x));
            [18, 12, 6, 0].map(|s| L64[(v >> s & 63) as usize] as char)
        })
        .take(19)
        .collect()
}

fn make(pw: &[u8], salt: &[u8], _c: [u32; 2]) -> Result<String> {
    let mut m = salt.to_vec();
    m.extend(format!("({})", hex(&digest(pw), true)).bytes());
    m.truncate(34);
    let mut b = [0u8; 15];
    b[..5].copy_from_slice(salt);
    b[5..].copy_from_slice(&digest(&m)[..10]);
    b[3] = b[3].wrapping_add(4);
    Ok(format!("(G{})", encode(&b)))
}

fn parse(s: &str) -> Result<(Vec<u8>, [u32; 2])> {
    let t = s
        .strip_prefix("(G")
        .and_then(|r| r.strip_suffix(')'))
        .filter(|t| t.len() == 19)
        .ok_or(BAD)?;
    let v: Vec<u32> = t
        .bytes()
        .map(|c| L64.iter().position(|x| *x == c).map(|p| p as u32))
        .collect::<Option<_>>()
        .ok_or(BAD)?;
    let at = |i: usize| v[4 * i] << 18 | v[4 * i + 1] << 12 | v[4 * i + 2] << 6 | v[4 * i + 3];
    let mut salt = [&at(0).to_be_bytes()[1..], &at(1).to_be_bytes()[1..3]].concat();
    salt[3] = salt[3].wrapping_sub(4);
    Ok((salt, [0, 0]))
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
        let mine = make(password, &salt, c)?;
        Ok(ct_eq(&mine.as_bytes()[..20], &phc.as_bytes()[..20]))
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
        assert!(h.hash(&[b'a'; PW_MAX + 1], &[b'1'; 5]).is_err());
        assert!(h.hash(b"a", &[b'1'; 6]).is_err());
    }
}
