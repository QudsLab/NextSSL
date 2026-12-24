//! Adapter: OCRA (RFC 6287) challenge-response codes (Rust glue over existing primitives) -> nextssl `Mac`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY: Len = Len::range(1, 128);
const OUT: Len = Len::range(4, 10);
const DATA: Len = Len::range(150, 1300);

use hmac::{Hmac, KeyInit, Mac as _};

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

const BAD: Error = Error::InvalidInput(
    "the data must be an OCRA suite, a zero byte and the DataInput of that suite",
);

fn mac<D: hmac::EagerHash>(key: &[u8], data: &[u8]) -> Result<Vec<u8>>
where
    Hmac<D>: hmac::Mac + KeyInit,
{
    let mut m =
        <Hmac<D> as KeyInit>::new_from_slice(key).map_err(|_| Error::Backend("hmac key"))?;
    m.update(data);
    Ok(m.finalize().into_bytes().to_vec())
}

fn number(s: &str) -> Result<usize> {
    if s.is_empty() || s.len() > 3 || !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(BAD);
    }
    s.parse().map_err(|_| BAD)
}

/// Length of the DataInput `[C] | Q | [P | S | T]` that the last part of the suite asks for.
fn data_len(parts: &str) -> Result<usize> {
    let mut rest = parts;
    let mut n = 0;
    if let Some(r) = rest.strip_prefix("C-") {
        rest = r;
        n += 8;
    }
    let mut f = rest.split('-');
    let q = f.next().unwrap_or("");
    let (kind, size) = q.split_at_checked(2).ok_or(BAD)?;
    if !matches!(kind, "QA" | "QN" | "QH") || !(4..=64).contains(&number(size)?) {
        return Err(BAD);
    }
    n += 128;
    let mut last = 0;
    for p in f {
        let (order, add) = match p {
            "PSHA1" => (1, 20),
            "PSHA256" => (1, 32),
            "PSHA512" => (1, 64),
            _ if p.starts_with('S') && p.len() == 4 => (2, number(&p[1..])?),
            _ if p.starts_with('T') && p.ends_with(['S', 'M', 'H']) => {
                number(&p[1..p.len() - 1])?;
                (3, 8)
            }
            _ => return Err(BAD),
        };
        if order <= last {
            return Err(BAD);
        }
        last = order;
        n += add;
    }
    Ok(n)
}

/// Data: `suite | 0x00 | DataInput`. Tag: as many ASCII digits as the suite says (4 to 10).
fn run(
    _op: u8,
    key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let at = input.iter().position(|b| *b == 0).ok_or(BAD)?;
    let suite = core::str::from_utf8(&input[..at]).map_err(|_| BAD)?;
    let (hash, rest) = suite
        .strip_prefix("OCRA-1:HOTP-")
        .and_then(|r| r.split_once('-'))
        .ok_or(BAD)?;
    let (n, parts) = rest.split_once(':').ok_or(BAD)?;
    if number(n)? != out.len() || input.len() != at + 1 + data_len(parts)? {
        return Err(BAD);
    }
    let d = match hash {
        "SHA1" => mac::<sha1::Sha1>(key, input)?,
        "SHA256" => mac::<sha2::Sha256>(key, input)?,
        "SHA512" => mac::<sha2::Sha512>(key, input)?,
        _ => return Err(BAD),
    };
    digits(&d, out);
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
        assert!(vectors.len() >= 70);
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
