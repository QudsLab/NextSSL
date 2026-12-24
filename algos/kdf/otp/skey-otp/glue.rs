//! S/KEY one-time password system. Follows RFC 2289. `key` is the pass phrase (10 to 63 characters), `salt` the seed (1
//! to 16 letters or digits, made lower case), `count` the number of further hash steps. The result is the 64-bit
//! password in hexadecimal order; the six-word form is an encoding of it. MD4, MD5 and SHA-1: legacy only.

use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};
use sha1::Digest;

const KEY: Len = Len::range(10, 63);
const SALT: Len = Len::range(1, 16);
const OUT: Len = Len::fixed(8);

#[derive(Clone, Copy)]
enum Hash {
    Md4,
    Md5,
    Sha1,
}

/// One hash step with the folding to 64 bits of appendix A.
fn step(h: Hash, data: &[u8]) -> Zeroizing<[u8; 8]> {
    let mut d = Zeroizing::new(match h {
        Hash::Md4 => md4::Md4::digest(data).to_vec(),
        Hash::Md5 => md5::Md5::digest(data).to_vec(),
        Hash::Sha1 => sha1::Sha1::digest(data).to_vec(),
    });
    let mut out = Zeroizing::new([0u8; 8]);
    if matches!(h, Hash::Sha1) {
        // the five words are little-endian in the result; the last one is folded into the first
        d.chunks_mut(4).for_each(|w| w.reverse());
    }
    for (i, b) in d.iter().enumerate() {
        out[i % 8] ^= b;
    }
    out
}

struct Alg {
    hash: Hash,
    count: u32,
}

impl Kdf for Alg {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            salt: Some(SALT),
            info: Some(Len::fixed(0)),
            out: Some(OUT),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        KEY.check("key", ikm.len())?;
        SALT.check("salt", salt.len())?;
        Len::fixed(0).check("info", info.len())?;
        OUT.check("out", out.len())?;
        if !salt.iter().all(u8::is_ascii_alphanumeric) {
            return Err(Error::InvalidInput("the seed must be letters and digits"));
        }
        let first = Zeroizing::new([&salt.to_ascii_lowercase()[..], ikm.as_bytes()].concat());
        let r = (0..self.count).fold(step(self.hash, &first), |s, _| step(self.hash, &s[..]));
        out.copy_from_slice(&r[..]);
        Ok(())
    }
}

/// Registry constructor. `hash`: `md4`, `md5` or `sha1` (default). `count`: hash steps after the first one.
pub fn new(params: &Params) -> Result<Box<dyn Kdf>> {
    let hash = match params.opt_str("hash")?.unwrap_or("sha1") {
        "md4" => Hash::Md4,
        "md5" => Hash::Md5,
        "sha1" => Hash::Sha1,
        _ => return Err(Error::InvalidInput("hash must be md4, md5 or sha1")),
    };
    let count = params.opt_u32("count")?.unwrap_or(99);
    if count > 1 << 20 {
        return Err(Error::InvalidInput("count is above 2^20"));
    }
    Ok(Box::new(Alg { hash, count }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let hash = match v["params"]["hash"].as_str().unwrap() {
                "md4" => Hash::Md4,
                "md5" => Hash::Md5,
                _ => Hash::Sha1,
            };
            let count = v["params"]["count"].as_u64().unwrap() as u32;
            let mut out = [0u8; 8];
            let key = SymmetricKey::from_bytes(&unhex(&v["key_hex"]), KEY).unwrap();
            Alg { hash, count }
                .derive(&key, &unhex(&v["salt_hex"]), b"", &mut out)
                .unwrap();
            assert_eq!(out[..], unhex(&v["out_hex"]), "{}", v["id"]);
        }
        let key = SymmetricKey::from_bytes(b"A_Valid_Pass_Phrase", KEY).unwrap();
        let a = Alg {
            hash: Hash::Md5,
            count: 99,
        };
        for bad in [&b"Length_Okay"[..], b"LengthOfSeventeen", b"A Seed", b""] {
            assert!(a.derive(&key, bad, b"", &mut [0; 8]).is_err());
        }
    }
}
