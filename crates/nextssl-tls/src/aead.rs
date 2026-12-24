//! TLS 1.3 record protection (RFC 8446 section 5.2).
//!
//! Follows rustls' ring provider (`src/crypto/ring/tls13.rs`, rustls 0.23.49) line for line; only the
//! AEAD call is the NextSSL crate (`AeadKeyed`, key schedule done once per traffic key).

use std::sync::OnceLock;

use nextssl_core::{AeadKeyed, Len, Params, SymmetricKey, Zeroizing};
use rustls::crypto::cipher::{
    make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::{ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion};

const TAG_LEN: usize = 16;

pub(crate) struct NslAead {
    pub(crate) get: fn() -> &'static dyn nextssl_core::Aead,
    secrets: fn(AeadKey, Iv) -> ConnectionTrafficSecrets,
    pub(crate) key_len: usize,
}

pub(crate) static AES_256_GCM: NslAead = NslAead {
    get: aes_256_gcm,
    secrets: |key, iv| ConnectionTrafficSecrets::Aes256Gcm { key, iv },
    key_len: 32,
};
#[cfg(feature = "commonssl")]
pub(crate) static CHACHA20_POLY1305: NslAead = NslAead {
    get: chacha20_poly1305,
    secrets: |key, iv| ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv },
    key_len: 32,
};

#[cfg(any(feature = "compat", feature = "quic"))]
pub(crate) static AES_128_GCM: NslAead = NslAead {
    get: aes_128_gcm,
    secrets: |key, iv| ConnectionTrafficSecrets::Aes128Gcm { key, iv },
    key_len: 16,
};

#[cfg(any(feature = "compat", feature = "quic"))]
pub(crate) fn aes_128_gcm() -> &'static dyn nextssl_core::Aead {
    static C: OnceLock<Box<dyn nextssl_core::Aead>> = OnceLock::new();
    crate::once(
        &C,
        || nextssl_algo_aes_128_gcm::new(&Params::new()),
        "aes-128-gcm",
    )
}

pub(crate) fn aes_256_gcm() -> &'static dyn nextssl_core::Aead {
    static C: OnceLock<Box<dyn nextssl_core::Aead>> = OnceLock::new();
    crate::once(
        &C,
        || nextssl_algo_aes_256_gcm_linux::new(&Params::new()),
        "aes-256-gcm",
    )
}

#[cfg(feature = "commonssl")]
pub(crate) fn chacha20_poly1305() -> &'static dyn nextssl_core::Aead {
    static C: OnceLock<Box<dyn nextssl_core::Aead>> = OnceLock::new();
    crate::once(
        &C,
        || nextssl_algo_chacha20_poly1305_ossl::new(&Params::new()),
        "chacha20-poly1305",
    )
}

impl NslAead {
    /// `None` only for a key of the wrong length, which rustls never passes (it asks `key_len`);
    /// every record then fails with an explicit error instead of a panic.
    pub(crate) fn keyed(&self, key: &AeadKey) -> Option<Box<dyn AeadKeyed>> {
        let k = SymmetricKey::from_bytes(key.as_ref(), Len::fixed(self.key_len)).ok()?;
        (self.get)().with_key(&k).ok()
    }
}

impl Tls13AeadAlgorithm for NslAead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Encrypter {
            keyed: self.keyed(&key),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Decrypter {
            keyed: self.keyed(&key),
            iv,
        })
    }

    fn key_len(&self) -> usize {
        self.key_len
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok((self.secrets)(key, iv))
    }
}

struct Encrypter {
    keyed: Option<Box<dyn AeadKeyed>>,
    iv: Iv,
}

struct Decrypter {
    keyed: Option<Box<dyn AeadKeyed>>,
    iv: Iv,
}

impl MessageEncrypter for Encrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let keyed = self.keyed.as_ref().ok_or(Error::EncryptError)?;
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);
        // TLSInnerPlaintext = content || type (no padding), sealed in place.
        let mut buf = Zeroizing::new(Vec::with_capacity(total_len));
        msg.payload.copy_to_vec(&mut buf);
        buf.extend_from_slice(&msg.typ.to_array());
        keyed
            .seal_in_place(&nonce, &aad, &mut buf)
            .map_err(|_| Error::EncryptError)?;
        let mut payload = PrefixedPayload::with_capacity(buf.len());
        payload.extend_from_slice(&buf);
        // All TLS 1.3 records carry the legacy version 0x0303 (RFC 8446 section 5.1).
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for Decrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let keyed = self.keyed.as_ref().ok_or(Error::DecryptError)?;
        let payload = &mut msg.payload;
        if payload.len() < TAG_LEN {
            return Err(Error::DecryptError);
        }
        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(payload.len());
        let plain = keyed
            .open(&nonce, &aad, payload)
            .map_err(|_| Error::DecryptError)?;
        payload[..plain.len()].copy_from_slice(&plain);
        payload.truncate(plain.len());
        msg.into_tls13_unpadded_message()
    }
}
