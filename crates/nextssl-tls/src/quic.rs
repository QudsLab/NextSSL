//! QUIC packet protection (RFC 9001 section 5) for the provider's TLS 1.3 suites.
//!
//! Follows rustls' ring provider (`src/crypto/ring/quic.rs`, rustls 0.23.49) line for line; only the
//! primitive calls are NextSSL crates:
//!
//! - packet protection: the suite's AEAD crate (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), keyed
//!   once per packet key;
//! - header protection: one AES block (RFC 9001 section 5.4.3) with the AES block cipher crate, or the
//!   ChaCha20 keystream (section 5.4.4) with the ChaCha20 stream cipher crate.
//!
//! Limits are RFC 9001 section 6.6 (as rustls' ring provider): AES-GCM 2^23 packets confidentiality and
//! 2^52 integrity, ChaCha20-Poly1305 2^36 integrity.

use std::sync::OnceLock;

use nextssl_core::{AeadKeyed, BlockCipher, KeyedBlockCipher, Len, Params, SymmetricKey, Value};
use rustls::crypto::cipher::{AeadKey, Iv, Nonce};
use rustls::quic;
use rustls::Error;

use crate::aead::NslAead;

const TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;

/// Which header protection function a suite uses.
#[derive(Clone, Copy)]
enum Hp {
    Aes128,
    Aes256,
    ChaCha20,
}

pub(crate) struct KeyBuilder {
    packet: &'static NslAead,
    header: Hp,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

pub(crate) static AES_128_GCM: KeyBuilder = KeyBuilder {
    packet: &crate::aead::AES_128_GCM,
    header: Hp::Aes128,
    confidentiality_limit: 1 << 23,
    integrity_limit: 1 << 52,
};

pub(crate) static AES_256_GCM: KeyBuilder = KeyBuilder {
    packet: &crate::aead::AES_256_GCM,
    header: Hp::Aes256,
    confidentiality_limit: 1 << 23,
    integrity_limit: 1 << 52,
};

pub(crate) static CHACHA20_POLY1305: KeyBuilder = KeyBuilder {
    packet: &crate::aead::CHACHA20_POLY1305,
    header: Hp::ChaCha20,
    confidentiality_limit: u64::MAX,
    integrity_limit: 1 << 36,
};

/// The suite RFC 9001 section 5.2 fixes for Initial packets (TLS_AES_128_GCM_SHA256), for QUIC stacks
/// (quinn: `QuicClientConfig::with_initial`) that take it explicitly. It is not in the profiles' suites; see [`provider`].
pub fn initial_suite() -> quic::Suite {
    quic::Suite {
        suite: &crate::suites::TLS13_AES_128_GCM_SHA256,
        quic: &AES_128_GCM,
    }
}

/// The provider of `profile` for `rustls::quic` connections: TLS_AES_128_GCM_SHA256 is added as the last choice, because
/// rustls takes the Initial-packet suite from the configured suites and refuses a QUIC connection without it.
///
/// Consequence: that suite is also offered for the handshake. Two endpoints built with this function agree on the
/// profile's first suite (AES-256-GCM); a foreign server may pick AES-128-GCM. An application that must not accept that
/// checks `negotiated_cipher_suite()` after the handshake.
pub fn provider(profile: crate::Profile) -> rustls::crypto::CryptoProvider {
    let mut p = crate::provider(profile);
    let initial = rustls::SupportedCipherSuite::Tls13(&crate::suites::TLS13_AES_128_GCM_SHA256);
    if !p.cipher_suites.contains(&initial) {
        p.cipher_suites.push(initial);
    }
    p
}

impl quic::Algorithm for KeyBuilder {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        Box::new(PacketKey {
            keyed: self.packet.keyed(&key),
            iv,
            confidentiality_limit: self.confidentiality_limit,
            integrity_limit: self.integrity_limit,
        })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        Box::new(HeaderProtectionKey::new(self.header, &key))
    }

    fn aead_key_len(&self) -> usize {
        self.packet.key_len
    }
}

struct PacketKey {
    /// `None` only for a key of the wrong length, which rustls never passes (it asks `aead_key_len`);
    /// every packet then fails with an explicit error.
    keyed: Option<Box<dyn AeadKeyed>>,
    iv: Iv,
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl PacketKey {
    fn seal(&self, nonce: &[u8], header: &[u8], payload: &mut [u8]) -> Result<quic::Tag, Error> {
        let keyed = self.keyed.as_ref().ok_or(Error::EncryptError)?;
        let sealed = keyed
            .seal(nonce, header, payload)
            .map_err(|_| Error::EncryptError)?;
        // `seal` returns ciphertext || tag; the ciphertext has the payload's length.
        if sealed.len() != payload.len() + TAG_LEN {
            return Err(Error::EncryptError);
        }
        let (ct, tag) = sealed.split_at(payload.len());
        payload.copy_from_slice(ct);
        Ok(quic::Tag::from(tag))
    }

    fn open<'a>(
        &self,
        nonce: &[u8],
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let keyed = self.keyed.as_ref().ok_or(Error::DecryptError)?;
        if payload.len() < TAG_LEN {
            return Err(Error::DecryptError);
        }
        let plain = keyed
            .open(nonce, header, payload)
            .map_err(|_| Error::DecryptError)?;
        let n = plain.len();
        if n != payload.len() - TAG_LEN {
            return Err(Error::DecryptError);
        }
        payload[..n].copy_from_slice(&plain);
        Ok(&payload[..n])
    }
}

impl quic::PacketKey for PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        self.seal(&Nonce::new(&self.iv, packet_number).0, header, payload)
    }

    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, Error> {
        let nonce = Nonce::for_path(path_id, &self.iv, packet_number).0;
        self.seal(&nonce, header, payload)
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.open(&Nonce::new(&self.iv, packet_number).0, header, payload)
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let nonce = Nonce::for_path(path_id, &self.iv, packet_number).0;
        self.open(&nonce, header, payload)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

fn aes_128() -> &'static dyn BlockCipher {
    static C: OnceLock<Box<dyn BlockCipher>> = OnceLock::new();
    crate::once(&C, || nextssl_algo_aes_128::new(&Params::new()), "aes-128")
}

fn aes_256() -> &'static dyn BlockCipher {
    static C: OnceLock<Box<dyn BlockCipher>> = OnceLock::new();
    crate::once(&C, || nextssl_algo_aes_256::new(&Params::new()), "aes-256")
}

enum HpKey {
    /// The expanded AES key (`None` for a key of the wrong length: every mask then fails).
    Aes(Option<Box<dyn KeyedBlockCipher>>),
    /// The 32-byte ChaCha20 key; the counter differs per sample, so the cipher is built per mask.
    ChaCha20(Option<SymmetricKey>),
}

struct HeaderProtectionKey(HpKey);

impl HeaderProtectionKey {
    fn new(hp: Hp, key: &AeadKey) -> Self {
        let k = key.as_ref();
        Self(match hp {
            Hp::Aes128 => HpKey::Aes(
                SymmetricKey::from_bytes(k, Len::fixed(16))
                    .and_then(|k| aes_128().keyed(&k))
                    .ok(),
            ),
            Hp::Aes256 => HpKey::Aes(
                SymmetricKey::from_bytes(k, Len::fixed(32))
                    .and_then(|k| aes_256().keyed(&k))
                    .ok(),
            ),
            Hp::ChaCha20 => HpKey::ChaCha20(SymmetricKey::from_bytes(k, Len::fixed(32)).ok()),
        })
    }

    /// The 5-byte mask of RFC 9001 section 5.4.3 (AES) or 5.4.4 (ChaCha20).
    fn new_mask(&self, sample: &[u8]) -> Result<[u8; 5], Error> {
        if sample.len() != SAMPLE_LEN {
            return Err(Error::General("sample of invalid length".into()));
        }
        let fail = || Error::General("header protection failed".into());
        let mut mask = [0u8; 5];
        match &self.0 {
            HpKey::Aes(keyed) => {
                // mask = AES-ECB(hp_key, sample)
                let mut block = [0u8; SAMPLE_LEN];
                block.copy_from_slice(sample);
                keyed
                    .as_ref()
                    .ok_or_else(fail)?
                    .encrypt_block(&mut block)
                    .map_err(|_| fail())?;
                mask.copy_from_slice(&block[..5]);
            }
            HpKey::ChaCha20(key) => {
                // counter = sample[0..4] (little-endian), nonce = sample[4..16],
                // mask = ChaCha20(hp_key, counter, nonce, {0,0,0,0,0}).
                let key = key.as_ref().ok_or_else(fail)?;
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                // The ChaCha20 crate refuses the last block counter (2^32 - 1), which its upstream
                // never produces; such a sample fails explicitly (probability 2^-32 per packet).
                let cipher = nextssl_algo_chacha20::new(
                    &Params::new().with("initial_counter", Value::U32(counter)),
                )
                .map_err(|_| fail())?;
                cipher
                    .apply_keystream(key, &sample[4..], &mut mask)
                    .map_err(|_| fail())?;
            }
        }
        Ok(mask)
    }

    fn xor_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        masked: bool,
    ) -> Result<(), Error> {
        // "Header Protection Application", RFC 9001 section 5.4.1, as rustls' ring provider.
        let mask = self.new_mask(sample)?;
        let (first_mask, pn_mask) = (mask[0], &mask[1..]);
        if packet_number.len() > pn_mask.len() {
            return Err(Error::General("packet number too long".into()));
        }
        // Infallible from here on; before this point `first` and `packet_number` are unchanged.
        const LONG_HEADER_FORM: u8 = 0x80;
        let bits = match *first & LONG_HEADER_FORM == LONG_HEADER_FORM {
            true => 0x0f,  // long header: 4 bits masked
            false => 0x1f, // short header: 5 bits masked
        };
        let first_plain = match masked {
            // When unmasking, use the packet length bits after unmasking.
            true => *first ^ (first_mask & bits),
            // When masking, use the packet length bits before masking.
            false => *first,
        };
        let pn_len = (first_plain & 0x03) as usize + 1;
        *first ^= first_mask & bits;
        for (dst, m) in packet_number.iter_mut().zip(pn_mask).take(pn_len) {
            *dst ^= m;
        }
        Ok(())
    }
}

impl quic::HeaderProtectionKey for HeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.xor_in_place(sample, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.xor_in_place(sample, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}
