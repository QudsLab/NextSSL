//! HMAC for rustls' `HkdfUsingHmac` (the TLS 1.3 key schedule) and Finished messages.

use std::sync::OnceLock;

use nextssl_core::{Len, Mac, MacKeyed, Params, SymmetricKey, Value, Zeroizing};
use rustls::crypto::hmac::{Hmac, Key, Tag};

pub(crate) struct NslHmac {
    get: fn() -> &'static dyn Mac,
    out_len: usize,
}

#[cfg(feature = "commonssl")]
pub(crate) static HMAC_SHA256: NslHmac = NslHmac {
    get: hmac_sha256,
    out_len: 32,
};
pub(crate) static HMAC_SHA384: NslHmac = NslHmac {
    get: hmac_sha384,
    out_len: 48,
};

fn hmac_with(hash: &str) -> nextssl_core::Result<Box<dyn Mac>> {
    nextssl_algo_hmac::new(&Params::new().with("hash", Value::Str(hash.into())))
}

#[cfg(feature = "commonssl")]
fn hmac_sha256() -> &'static dyn Mac {
    static C: OnceLock<Box<dyn Mac>> = OnceLock::new();
    crate::once(&C, || hmac_with("sha256"), "hmac-sha256")
}

fn hmac_sha384() -> &'static dyn Mac {
    static C: OnceLock<Box<dyn Mac>> = OnceLock::new();
    crate::once(&C, || hmac_with("sha384"), "hmac-sha384")
}

impl Hmac for NslHmac {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        // HMAC pads a short key with zero bytes to the block size (RFC 2104 step 1), so the empty key
        // and the one-byte key 0x00 give the same MAC. The HMAC crate requires at least one key byte.
        let key = if key.is_empty() { &[0u8][..] } else { key };
        let keyed = SymmetricKey::from_bytes(key, Len::range(1, usize::MAX))
            .and_then(|k| (self.get)().with_key(&k));
        Box::new(HKey {
            keyed,
            out_len: self.out_len,
        })
    }

    fn hash_output_len(&self) -> usize {
        self.out_len
    }
}

struct HKey {
    keyed: nextssl_core::Result<Box<dyn MacKeyed>>,
    out_len: usize,
}

impl Key for HKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> Tag {
        // The input can be key material (HKDF-Extract's IKM), so the joined copy is wiped on drop.
        let total = first.len() + middle.iter().map(|m| m.len()).sum::<usize>() + last.len();
        let mut data = Zeroizing::new(Vec::with_capacity(total));
        data.extend_from_slice(first);
        for m in middle {
            data.extend_from_slice(m);
        }
        data.extend_from_slice(last);
        let mut out = Zeroizing::new([0u8; 64]);
        let r = match &self.keyed {
            Ok(k) => k.tag(&data, &mut out[..self.out_len]),
            Err(e) => Err(e.clone()),
        };
        match r {
            Ok(()) => Tag::new(&out[..self.out_len]),
            // HMAC takes any key of 1 byte or more (made so above) and any data length; the full
            // tag length is always allowed. rustls' `Key` has no error path.
            Err(e) => panic!("nextssl-tls: HMAC failed: {e}"),
        }
    }

    fn tag_len(&self) -> usize {
        self.out_len
    }
}
