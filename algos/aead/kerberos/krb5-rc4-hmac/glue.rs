//! Adapter: Kerberos 5 encryption type rc4-hmac (RFC 4757, Windows) (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(16);
const NONCE: Len = Len::fixed(8);
const AAD: Len = Len::fixed(4);
const TAG: usize = 24;
const DATA: Len = Len::range(0, 16777216);

use hmac::{Hmac, KeyInit, Mac};
use rc4::{Rc4, StreamCipher};
use subtle::ConstantTimeEq;

fn hmac(key: &[u8], d: &[u8]) -> Result<[u8; 16]> {
    let mut m =
        <Hmac<md5::Md5> as KeyInit>::new_from_slice(key).map_err(|_| Error::Backend("hmac key"))?;
    m.update(d);
    Ok(m.finalize().into_bytes().into())
}

/// K1 = HMAC(key, usage little-endian), checksum = HMAC(K1, confounder | text), RC4 key = HMAC(K1, checksum).
/// Output: checksum | RC4(confounder | text).
fn run(op: u8, key: &[u8], nonce: &[u8], aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    // Windows uses other numbers for two usages (krb5int_arcfour_translate_usage)
    let t = match u32::from_be_bytes([aad[0], aad[1], aad[2], aad[3]]) {
        3 => 8,
        23 => 13,
        t => t,
    };
    let k1 = Zeroizing::new(hmac(key, &t.to_le_bytes())?);
    let rc4 = |t: &[u8], d: &mut [u8]| -> Result<()> {
        let k3 = Zeroizing::new(hmac(&k1[..], t)?);
        let mut c = Rc4::new_from_slice(&k3[..]).map_err(|_| Error::Backend("RC4 key"))?;
        c.apply_keystream(d);
        Ok(())
    };
    if op == 0 {
        let p = Zeroizing::new([nonce, input].concat());
        let (t, ct) = out.split_at_mut(16);
        t.copy_from_slice(&hmac(&k1[..], &p)?);
        ct.copy_from_slice(&p);
        rc4(t, ct)
    } else {
        let (t, ct) = input.split_at(16);
        let mut d = Zeroizing::new(ct.to_vec());
        rc4(t, &mut d)?;
        let ok = hmac(&k1[..], &d)?[..].ct_eq(t) & d[..8].ct_eq(nonce);
        if !bool::from(ok) {
            return Err(Error::AuthenticationFailed);
        }
        out.copy_from_slice(&d[8..]);
        Ok(())
    }
}

struct Impl;

impl Aead for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(KEY),
            nonce: Some(NONCE),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        AAD.check("aad", aad.len())?;
        DATA.check("data", pt.len())?;
        let mut out = vec![0u8; pt.len() + TAG];
        run(0, key.as_bytes(), nonce, aad, pt, &mut out)?;
        Ok(out)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        KEY.check("key", key.len())?;
        NONCE.check("nonce", nonce.len())?;
        AAD.check("aad", aad.len())?;
        let n = ct
            .len()
            .checked_sub(TAG)
            .ok_or(Error::AuthenticationFailed)?;
        DATA.check("data", n)?;
        let mut out = Zeroizing::new(vec![0u8; n]);
        run(1, key.as_bytes(), nonce, aad, ct, &mut out)?;
        Ok(out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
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
        assert!(vectors.len() >= 17);
        for v in vectors {
            let k = unhex(v["key_hex"].as_str().unwrap());
            let n = unhex(v["nonce_hex"].as_str().unwrap());
            let a = unhex(v["aad_hex"].as_str().unwrap());
            let m = unhex(v["pt_hex"].as_str().unwrap());
            let want = unhex(v["ct_hex"].as_str().unwrap());
            let g = c.seal(&key(&k), &n, &a, &m).unwrap();
            assert_eq!(
                &c.open(&key(&k), &n, &a, &want).unwrap()[..],
                &m[..],
                "{} open",
                v["id"]
            );
            let mut bad = want.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(c.open(&key(&k), &n, &a, &bad).is_err());
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
