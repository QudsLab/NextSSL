//! Adapter: poly1305-aes = D. J. Bernstein's poly1305aes-20050218 (portable `poly1305aes_53` with `aes_big`,
//! verbatim public-domain C, symbols renamed `nextssl__poly1305_aes__*`) -> nextssl `Mac`. Wiring only.
//! Key = k (AES-128 key, 16 bytes) || r (16 bytes). r must already be clamped as the paper requires
//! (r[3], r[7], r[11], r[15] < 16 and r[4], r[8], r[12] divisible by 4): an unclamped r is an error, never clamped
//! silently. Message layout: data = 16-byte nonce || message (the Mac trait has no nonce argument). 16-byte tag.
//! Never use one nonce twice under one key. `aes_big` is table-based AES: not constant time.

use nextssl_core::{ct_eq, Error, Len, Mac, Params, Result, Sizes, SymmetricKey};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 16;
const TAG_LEN: usize = 16;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::{c_int, c_uint};
    extern "C" {
        #[link_name = "nextssl__poly1305_aes__ns_tag"]
        pub fn tag(out: *mut u8, kr: *const u8, n: *const u8, m: *const u8, l: c_uint);
        #[link_name = "nextssl__poly1305_aes__ns_verify"]
        pub fn verify(a: *const u8, kr: *const u8, n: *const u8, m: *const u8, l: c_uint) -> c_int;
    }
}

/// Key bytes, nonce, message and message length, checked.
type Parts<'a> = (&'a [u8], &'a [u8], &'a [u8], core::ffi::c_uint);

/// Checks the key length and the clamping of r, and splits data into nonce and message.
fn parts<'a>(key: &'a SymmetricKey, data: &'a [u8]) -> Result<Parts<'a>> {
    let k = key.as_bytes();
    Len::fixed(KEY_LEN).check("key", k.len())?;
    let r = &k[16..];
    if r[3] > 15
        || r[7] > 15
        || r[11] > 15
        || r[15] > 15
        || r[4] & 3 != 0
        || r[8] & 3 != 0
        || r[12] & 3 != 0
    {
        return Err(Error::InvalidInput(
            "poly1305-aes: r (key bytes 16..32) is not clamped",
        ));
    }
    Len::range(NONCE_LEN, usize::MAX).check("data (16-byte nonce || message)", data.len())?;
    let (n, m) = data.split_at(NONCE_LEN);
    let l = core::ffi::c_uint::try_from(m.len()).map_err(|_| {
        Error::InvalidInput("poly1305-aes: message longer than the upstream's unsigned int")
    })?;
    Ok((k, n, m, l))
}

struct Impl;

impl Mac for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(KEY_LEN)),
            tag: Some(Len::fixed(TAG_LEN)),
            block: Some(Len::fixed(NONCE_LEN)),
            ..Sizes::NONE
        }
    }

    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::fixed(TAG_LEN).check("tag", out.len())?;
        let (k, n, m, l) = parts(key, data)?;
        // SAFETY: out is TAG_LEN = 16 bytes, k is 32 bytes, n is 16 bytes (all checked above) and m is l bytes; the
        // callee reads and writes only those and keeps no pointer.
        #[allow(unsafe_code)]
        unsafe {
            ffi::tag(out.as_mut_ptr(), k.as_ptr(), n.as_ptr(), m.as_ptr(), l)
        };
        Ok(())
    }

    fn verify(&self, key: &SymmetricKey, data: &[u8], tag: &[u8]) -> Result<bool> {
        Len::fixed(TAG_LEN).check("tag", tag.len())?;
        let (k, n, m, l) = parts(key, data)?;
        // SAFETY: as in `tag`; `tag` is 16 bytes (checked). poly1305aes_53_verify compares in constant time.
        #[allow(unsafe_code)]
        let ok = unsafe { ffi::verify(tag.as_ptr(), k.as_ptr(), n.as_ptr(), m.as_ptr(), l) };
        // Upstream returns nonzero for a match ((0 - 1) >> 8 = 0x00ffffff from poly1305aes_53_isequal), 0 otherwise.
        // Recompute and compare too, so a convention slip cannot pass a forgery.
        let mut mine = [0u8; TAG_LEN];
        self.tag(key, data, &mut mine)?;
        Ok(ok != 0 && ct_eq(&mine, tag))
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
        SymmetricKey::from_bytes(b, Len::range(0, usize::MAX)).unwrap()
    }

    #[test]
    fn kat_and_tampered_keys() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("kat.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let m = new(&Params::new()).unwrap();
        let (mut ok, mut bad) = (0, 0);
        for v in doc["vectors"].as_array().unwrap() {
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let data = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["tag_hex"].as_str().unwrap());
            let mut out = [0u8; TAG_LEN];
            m.tag(&k, &data, &mut out).unwrap();
            assert_eq!(out.to_vec(), want, "{}", v["id"]);
            assert!(m.verify(&k, &data, &want).unwrap(), "{}", v["id"]);
            ok += 1;
        }
        for v in doc["not_verify"].as_array().unwrap() {
            let k = key(&unhex(v["key_hex"].as_str().unwrap()));
            let data = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["tag_hex"].as_str().unwrap());
            // A tampered key may also break the clamping of r: that is an error, which is a rejection too.
            assert!(!m.verify(&k, &data, &want).unwrap_or(false), "{}", v["id"]);
            bad += 1;
        }
        assert!(ok >= 108 && bad >= 108, "too few vectors ran: {ok} {bad}");
    }

    #[test]
    fn lengths_and_clamping() {
        let m = new(&Params::new()).unwrap();
        let k = key(&[0u8; KEY_LEN]);
        let mut out = [0u8; TAG_LEN];
        assert!(m.tag(&k, &[0u8; NONCE_LEN - 1], &mut out).is_err());
        assert!(m
            .tag(&k, &[0u8; NONCE_LEN], &mut [0u8; TAG_LEN - 1])
            .is_err());
        assert!(m
            .tag(&key(&[0u8; KEY_LEN - 1]), &[0u8; NONCE_LEN], &mut out)
            .is_err());
        let mut unclamped = [0u8; KEY_LEN];
        unclamped[16 + 3] = 0x10;
        assert!(m
            .tag(&key(&unclamped), &[0u8; NONCE_LEN], &mut out)
            .is_err());
        m.tag(&k, &[0u8; NONCE_LEN], &mut out).unwrap();
        out[0] ^= 1;
        assert!(!m.verify(&k, &[0u8; NONCE_LEN], &out).unwrap());
    }
}
