//! Adapter: HOTP (RFC 4226), HMAC-SHA-1, 6 digits (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::range(1, 128);
const OUT: Len = Len::fixed(6);
const DATA: Len = Len::fixed(8);

use hmac::{Hmac, KeyInit, Mac as _};

fn prf(key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    let mut m = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(key)
        .map_err(|_| Error::Backend("hmac key"))?;
    for p in parts {
        m.update(p);
    }
    Ok(m.finalize().into_bytes().to_vec())
}

/// Dynamic truncation (RFC 4226 section 5.3) to `out.len()` decimal digits.
fn digits(d: &[u8], out: &mut [u8]) {
    let at = usize::from(d[d.len() - 1] & 15);
    let mut v = u64::from(u32::from_be_bytes([
        d[at] & 0x7f,
        d[at + 1],
        d[at + 2],
        d[at + 3],
    ]));
    for o in out.iter_mut().rev() {
        *o = b'0' + (v % 10) as u8;
        v /= 10;
    }
}

/// Data: the 8-byte big-endian counter. Tag: six ASCII digits.
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    digits(&prf(key, &[input])?, out);
    Ok(())
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            tag: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        KEY.check("key", key.len())?;
        DATA.check("data", data.len())?;
        OUT.check("tag", out.len())?;
        run(0, key.as_bytes(), &[], &[], data, out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Mac>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn key(b: &[u8]) -> SymmetricKey {
        SymmetricKey::from_bytes(b, Len::fixed(b.len())).unwrap()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 22);
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let m = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["tag_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.tag(&key(&k), &m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
