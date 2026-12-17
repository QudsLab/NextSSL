//! One trait per [`Kind`](crate::Kind). Frozen by P1a: algorithm imports implement these and
//! nothing else, so new methods may only be added with a default body.
//!
//! Conventions that every implementation must follow:
//! - Every length is validated against the algorithm's own `sizes()` before use. A wrong
//!   length is `Error::InvalidLength` / `Error::BadOutputLen`, never a truncation or padding.
//! - Output buffers are exact: `out.len()` must be allowed by the matching size, otherwise the
//!   call fails. Nothing is written on error where the algorithm can avoid it.
//! - Inputs larger than [`MAX_INPUT_LEN`] are rejected by the shell; glue still checks limits
//!   the algorithm itself has (counter overflow, maximum message, maximum output).
//! - A feature the algorithm lacks returns `Error::Unsupported`; it is never emulated with a
//!   different algorithm.
//! - Anything secret is held in the zeroizing types from [`crate::keys`] or `Zeroizing<_>`.
//! - Instances are immutable `Send + Sync` objects unless the trait holds state
//!   (`EntropySource`, `Drbg`: `Send` only, `&mut self`).

use crate::keys::{
    Ciphertext, PrivateKey, PublicKey, Seed, Share, SharedSecret, Signature, StatefulKey,
    SymmetricKey,
};
use crate::len::fixed_nonzero;
use crate::{Error, Len, Result, Sizes};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use zeroize::Zeroizing;

/// Upper bound on any single input accepted by the shell (256 MiB).
pub const MAX_INPUT_LEN: usize = 1 << 28;

/// Fills a fresh [`Seed`] of the fixed length declared by `len` from `rng`.
/// `Error::Unsupported` when the algorithm declares no seed (`0` or absent).
fn draw_seed(rng: &mut dyn EntropySource, len: Option<crate::Len>) -> Result<Seed> {
    let n = fixed_nonzero(len)?;
    let mut buf = Zeroizing::new(vec![0u8; n]);
    rng.fill(&mut buf)?;
    Seed::from_bytes(&buf, crate::Len::fixed(n))
}

// ---------------------------------------------------------------------------------------
// Keyless primitives
// ---------------------------------------------------------------------------------------

/// Incremental (init / update / final) state of a [`Hash`], [`Xof`] or [`Mac`], for inputs that
/// do not fit in memory at once. Created by the `start` method of those traits.
///
/// The result over any split of the input into `update` calls equals the one-shot call over
/// the joined input. `finish` follows the one-shot output rule of the trait that created the
/// stream (hash: exactly `output_len()`; MAC: a declared tag length; XOF: any non-zero length).
/// Dropping a stream without `finish` is allowed; keyed state is wiped where the upstream allows.
pub trait Stream: Send {
    /// Absorbs `data`. Each call is limited to [`MAX_INPUT_LEN`]; the total is not limited by
    /// the shell (the algorithm may have its own maximum message length and returns an error).
    fn update(&mut self, data: &[u8]) -> Result<()>;
    /// Ends the stream and writes the result into `out`.
    fn finish(self: Box<Self>, out: &mut [u8]) -> Result<()>;
}

/// Cryptographic hash. Optional keyed modes (BLAKE2/3 `key`) are params, not a separate kind.
pub trait Hash: Send + Sync {
    fn output_len(&self) -> usize;
    /// `out.len()` must equal `output_len()`.
    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()>;
    /// Incremental hashing. `Error::Unsupported` when the glue has no incremental path yet
    /// (never emulated by buffering).
    fn start(&self) -> Result<Box<dyn Stream>> {
        Err(Error::Unsupported)
    }
}

/// Extendable-output function (SHAKE, BLAKE3 XOF, KangarooTwelve, ...).
/// Customization strings (cSHAKE) and similar are params.
pub trait Xof: Send + Sync {
    /// Fills all of `out`. `out` must be non-empty.
    fn squeeze(&self, data: &[u8], out: &mut [u8]) -> Result<()>;
    /// Incremental absorb; `finish` squeezes `out.len()` bytes. Same rules as [`Hash::start`].
    fn start(&self) -> Result<Box<dyn Stream>> {
        Err(Error::Unsupported)
    }
}

/// Non-cryptographic checksum (CRC, Adler, xxHash, ...). A separate kind from [`Hash`] so no
/// hash/KDF/PoW selector can pick one by accident; reachable through `root` only.
pub trait Checksum: Send + Sync {
    /// Sizes: `out`.
    fn sizes(&self) -> Sizes;
    /// `out.len()` must be allowed by `sizes().out`. Big-endian unless the standard says otherwise.
    fn checksum(&self, data: &[u8], out: &mut [u8]) -> Result<()>;
}

/// Keyless, reversible, strict text encoding (base64, hex, bech32, ...).
pub trait Encoding: Send + Sync {
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>>;
    /// Strict: non-canonical or malformed input is an error.
    fn decode(&self, text: &[u8]) -> Result<Vec<u8>>;
}

// ---------------------------------------------------------------------------------------
// Symmetric
// ---------------------------------------------------------------------------------------

/// Message authentication code.
pub trait Mac: Send + Sync {
    /// Sizes: `key` (range), `tag` (range; shorter tags are allowed only if declared).
    fn sizes(&self) -> Sizes;

    /// Writes a tag of exactly `out.len()` bytes. `out.len()` must be inside `sizes().tag`;
    /// truncation only happens because the caller asked for a declared shorter length.
    fn tag(&self, key: &SymmetricKey, data: &[u8], out: &mut [u8]) -> Result<()>;

    /// Constant-time verification. A tag of an undeclared length is `Err`, a wrong tag is
    /// `Ok(false)`. Implementations that override this must stay constant time.
    fn verify(&self, key: &SymmetricKey, data: &[u8], tag: &[u8]) -> Result<bool> {
        let allowed = self.sizes().tag.ok_or(Error::Unsupported)?;
        allowed.check("tag", tag.len())?;
        let mut mine = Zeroizing::new(vec![0u8; tag.len()]);
        self.tag(key, data, &mut mine)?;
        Ok(crate::ct_eq(&mine, tag))
    }

    /// Incremental MAC under `key` (checked like in `tag`); `finish` writes a tag of
    /// `out.len()` bytes, which must be a declared tag length. Same rules as [`Hash::start`].
    fn start(&self, _key: &SymmetricKey) -> Result<Box<dyn Stream>> {
        Err(Error::Unsupported)
    }

    /// Checks the key and prepares it once (HMAC: the padded inner and outer states); the returned
    /// object tags under that key with output identical to `tag`. Implementations with a costly key
    /// set-up override this; the default keeps a copy of the key and calls `tag`, so it is correct
    /// for every MAC but no faster.
    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn MacKeyed + 'a>> {
        check_key_len(self.sizes().key, key)?;
        Ok(Box::new(Rekeyed {
            alg: self,
            key: copy_key(key)?,
        }))
    }
}

/// A [`Mac`] bound to one key (`Mac::with_key`).
pub trait MacKeyed: Send + Sync {
    /// Same as [`Mac::tag`] under the bound key.
    fn tag(&self, data: &[u8], out: &mut [u8]) -> Result<()>;

    /// Same as [`Mac::verify`] under the bound key: a tag of an undeclared length is `Err` (from
    /// `tag`), a wrong tag is `Ok(false)`; the comparison is constant time.
    fn verify(&self, data: &[u8], tag: &[u8]) -> Result<bool> {
        let mut mine = Zeroizing::new(vec![0u8; tag.len()]);
        self.tag(data, &mut mine)?;
        Ok(crate::ct_eq(&mine, tag))
    }
}

/// Key derivation from existing key material (HKDF, KBKDF, X9.63, ...). Password hashing is
/// [`PwHash`].
pub trait Kdf: Send + Sync {
    /// Sizes: `out` (`min..=max` derivable bytes), optionally `key` (input keying material).
    fn sizes(&self) -> Sizes;

    /// One-shot derive. `out.len()` must be non-empty and inside `sizes().out`; asking for
    /// more than the KDF can produce is an error, not a short output.
    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()>;

    /// Extract step for extract-then-expand KDFs (HKDF). Returns the pseudorandom key.
    fn extract(&self, _ikm: &SymmetricKey, _salt: &[u8]) -> Result<SymmetricKey> {
        Err(Error::Unsupported)
    }

    /// Expand step; `prk` comes from [`Kdf::extract`] (or is already uniformly random).
    fn expand(&self, _prk: &SymmetricKey, _info: &[u8], _out: &mut [u8]) -> Result<()> {
        Err(Error::Unsupported)
    }
}

/// Password hashing / password-based KDF (Argon2, scrypt, bcrypt, PBKDF2, ...). Cost
/// parameters are instance params, validated against the `algo.toml` schema.
pub trait PwHash: Send + Sync {
    /// Sizes: `salt` (range), `out` (hash length for the configured params).
    fn sizes(&self) -> Sizes;

    /// Hashes `password` with the caller-supplied `salt` and returns a PHC string
    /// (`$id$v=..$params$salt$hash`) that records the algorithm id and all cost parameters.
    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String>;

    /// Verifies against a PHC string. The string is parsed strictly; its algorithm id must be
    /// this algorithm; its cost parameters must lie inside the schema ranges (so a hostile
    /// string cannot demand unbounded memory or time); the comparison is constant time.
    /// `Ok(false)` = wrong password, `Err` = malformed or out-of-policy string.
    fn verify(&self, password: &[u8], phc: &str) -> Result<bool>;

    /// Raw derivation (key-from-password engine): `out.len()` must be inside `sizes().out`.
    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()>;
}

/// Authenticated encryption with associated data.
pub trait Aead: Send + Sync {
    /// Sizes: `key`, `nonce` (range for variable-IV AEADs; `0` for nonce-less ones such as
    /// key wrap), `tag`.
    fn sizes(&self) -> Sizes;

    /// Returns `ciphertext || tag`. The nonce is chosen by the caller; the safe layer
    /// generates it and never reuses one under a key.
    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>>;

    /// Takes `ciphertext || tag`. Failure is `Error::AuthenticationFailed` and releases no
    /// plaintext.
    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>>;

    /// Checks the key and does its key schedule once; the returned object seals and opens under that
    /// key with output identical to `seal`/`open`. Implementations with a costly key schedule
    /// (AES-GCM tables, ...) override this; the default keeps a copy of the key and calls
    /// `seal`/`open`, so it is correct for every AEAD but no faster.
    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn AeadKeyed + 'a>> {
        check_key_len(self.sizes().key, key)?;
        Ok(Box::new(Rekeyed {
            alg: self,
            key: copy_key(key)?,
        }))
    }
}

/// An [`Aead`] bound to one key (`Aead::with_key`).
pub trait AeadKeyed: Send + Sync {
    /// Same as [`Aead::seal`] under the bound key.
    fn seal(&self, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>>;

    /// Same as [`Aead::open`] under the bound key.
    fn open(&self, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>>;

    /// Replaces the plaintext in `buf` with `ciphertext || tag` (the output of `seal`), reusing the
    /// buffer. The default calls `seal`; implementations that encrypt in place override it.
    fn seal_in_place(&self, nonce: &[u8], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        let ct = self.seal(nonce, aad, buf)?;
        buf.clear();
        buf.extend_from_slice(&ct);
        Ok(())
    }

    /// Streaming encryption (`encrypt = true`) or decryption of one message: key, nonce and `aad` are
    /// set once, the text then arrives in [`AeadStream::update`] calls of any length (as
    /// `EVP_EncryptUpdate` / `EVP_DecryptUpdate` on one OpenSSL context), and [`AeadStream::finish`]
    /// produces or checks the tag. AEADs without a streaming implementation return
    /// `Error::Unsupported`.
    fn stream<'b>(
        &'b self,
        nonce: &[u8],
        aad: &[u8],
        encrypt: bool,
    ) -> Result<Box<dyn AeadStream + 'b>> {
        let _ = (nonce, aad, encrypt);
        Err(Error::Unsupported)
    }
}

/// One AEAD message processed in pieces (see [`AeadKeyed::stream`]). Secret state is zeroized when the
/// value is dropped.
///
/// Decryption: the plaintext that `update` writes is NOT authenticated until `finish` returns `Ok`.
/// A caller must not use or release any of it before then, and must discard all of it when `finish`
/// fails.
pub trait AeadStream: Send {
    /// Encrypts or decrypts `buf` in place and authenticates the ciphertext. Fails, without
    /// processing, when the message would pass the algorithm's length limit.
    fn update(&mut self, buf: &mut [u8]) -> Result<()>;

    /// Ends the message. Encryption: writes the tag to `tag` (its exact length is the algorithm's tag
    /// size, else `Error::InvalidLength`). Decryption: checks `tag` and returns
    /// `Error::AuthenticationFailed` when it does not match.
    fn finish(self: Box<Self>, tag: &mut [u8]) -> Result<()>;
}

/// The default keyed object of `with_key`: the algorithm plus a copy of the key.
struct Rekeyed<'a, A: ?Sized> {
    alg: &'a A,
    key: SymmetricKey,
}

impl<A: Aead + ?Sized> AeadKeyed for Rekeyed<'_, A> {
    fn seal(&self, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.alg.seal(&self.key, nonce, aad, pt)
    }

    fn open(&self, nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.alg.open(&self.key, nonce, aad, ct)
    }
}

impl<A: Mac + ?Sized> MacKeyed for Rekeyed<'_, A> {
    fn tag(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        self.alg.tag(&self.key, data, out)
    }
}

impl<A: StreamCipher + ?Sized> StreamKeyed for Rekeyed<'_, A> {
    fn apply_keystream(&self, nonce: &[u8], data: &mut [u8]) -> Result<()> {
        self.alg.apply_keystream(&self.key, nonce, data)
    }
}

impl<A: BlockMode + ?Sized> BlockModeKeyed for Rekeyed<'_, A> {
    fn encrypt(&self, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.alg.encrypt(&self.key, nonce, pt)
    }

    fn decrypt(&self, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.alg.decrypt(&self.key, nonce, ct)
    }
}

/// `key` must fit the algorithm's key length (when it declares one).
fn check_key_len(len: Option<Len>, key: &SymmetricKey) -> Result<()> {
    match len {
        Some(l) => l.check("key", key.len()),
        None => Ok(()),
    }
}

fn copy_key(key: &SymmetricKey) -> Result<SymmetricKey> {
    SymmetricKey::from_bytes(key.as_bytes(), Len::range(0, usize::MAX))
}

/// Authenticated encryption with a *secret message number* (the CAESAR `nsec` input): `nsec` is encrypted inside the
/// ciphertext and recovered by `open`. Root only.
pub trait AeadNsec: Send + Sync {
    /// Sizes: `key`, `nonce` (the public message number), `tag` (total ciphertext expansion, including the encrypted
    /// secret message number).
    fn sizes(&self) -> Sizes;

    /// Exact length of the secret message number; any other length is `Error::InvalidLength`.
    fn nsec_len(&self) -> usize;

    /// Returns the ciphertext (`pt.len() + sizes().tag` bytes).
    fn seal(
        &self,
        key: &SymmetricKey,
        npub: &[u8],
        nsec: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>>;

    /// Returns `(plaintext, nsec)`. Failure is `Error::AuthenticationFailed` and releases neither.
    #[allow(clippy::type_complexity)]
    fn open(
        &self,
        key: &SymmetricKey,
        npub: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>)>;
}

/// Raw block permutation, one block at a time (AES, Camellia, ARIA, ...). Tweakable or
/// wide-block variants take their extra input as params.
pub trait BlockCipher: Send + Sync {
    /// Sizes: `key` (range), `block`.
    fn sizes(&self) -> Sizes;

    /// Expands `key` once; use the result for many blocks (what [`Mode`] does). The returned
    /// object holds round keys and must zeroize them on drop.
    fn keyed(&self, key: &SymmetricKey) -> Result<Box<dyn KeyedBlockCipher>>;

    /// One-off encryption of one block in place. `block.len()` must equal `sizes().block`.
    fn encrypt_block(&self, key: &SymmetricKey, block: &mut [u8]) -> Result<()> {
        self.keyed(key)?.encrypt_block(block)
    }

    /// One-off decryption of one block in place.
    fn decrypt_block(&self, key: &SymmetricKey, block: &mut [u8]) -> Result<()> {
        self.keyed(key)?.decrypt_block(block)
    }
}

/// A [`BlockCipher`] with its key schedule already computed.
pub trait KeyedBlockCipher: Send + Sync {
    fn block_len(&self) -> usize;
    /// `block.len()` must equal `block_len()`.
    fn encrypt_block(&self, block: &mut [u8]) -> Result<()>;
    fn decrypt_block(&self, block: &mut [u8]) -> Result<()>;
}

/// Native stream cipher (ChaCha, Salsa, RC4, ...). Keystream XOR is its own inverse.
pub trait StreamCipher: Send + Sync {
    /// Sizes: `key`, `nonce` (`0` for ciphers without one, e.g. RC4).
    fn sizes(&self) -> Sizes;

    /// XORs the keystream into `data` in place, starting at the beginning of the keystream
    /// (or at the `initial_counter` param if the cipher declares one). Fails, without
    /// processing, if `data` would exceed the cipher's keystream limit.
    fn apply_keystream(&self, key: &SymmetricKey, nonce: &[u8], data: &mut [u8]) -> Result<()>;

    /// Key schedule once (see [`Aead::with_key`]); the default calls `apply_keystream` with a copy of the key.
    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn StreamKeyed + 'a>> {
        check_key_len(self.sizes().key, key)?;
        Ok(Box::new(Rekeyed {
            alg: self,
            key: copy_key(key)?,
        }))
    }
}

/// A [`StreamCipher`] bound to one key (`StreamCipher::with_key`).
pub trait StreamKeyed: Send + Sync {
    /// Same as [`StreamCipher::apply_keystream`] under the bound key.
    fn apply_keystream(&self, nonce: &[u8], data: &mut [u8]) -> Result<()>;

    /// Streaming use of one keystream: `nonce` is set once, then every [`CipherStream::update`] goes on
    /// where the previous one stopped (as `EVP_EncryptUpdate` on one OpenSSL context), so a message may
    /// arrive in pieces of any length. Encryption and decryption are the same operation. Ciphers without
    /// a streaming implementation return `Error::Unsupported`.
    fn stream<'b>(&'b self, nonce: &[u8]) -> Result<Box<dyn CipherStream + 'b>> {
        let _ = nonce;
        Err(Error::Unsupported)
    }
}

/// One message processed in pieces under a key and IV set once (see [`StreamKeyed::stream`] and
/// [`BlockModeKeyed::stream`]). Secret state is zeroized when the value is dropped.
pub trait CipherStream: Send {
    /// Processes `buf` in place and continues the keystream or chain. Modes that only work on whole
    /// blocks (CBC) take a multiple of the block size per call and otherwise return
    /// `Error::InvalidInput` with `buf` unchanged. Fails, without processing, when `buf` would go
    /// past the cipher's keystream limit.
    fn update(&mut self, buf: &mut [u8]) -> Result<()>;
}

/// Unauthenticated mode of operation over any registered [`BlockCipher`] (ECB, CBC, CBC-CS1/2/3,
/// CFB, OFB, CTR, XTS). A mode is generic over the cipher, so each is imported once and
/// composes with every block cipher at run time. Authenticated compositions (GCM, CCM, OCB,
/// EAX, SIV) are concrete [`Aead`]s because their glue is cipher-specific. Padding is a mode
/// param; decryption reports bad padding as `Error::InvalidInput` and callers must not expose
/// that distinction on a network (padding oracles): prefer an AEAD.
pub trait Mode: Send + Sync {
    /// Sizes for this mode on `cipher`: `key` (XTS: twice the cipher key), `nonce` (IV or
    /// tweak), `block`. `Err` if the cipher is unsuitable (e.g. XTS needs a 128-bit block).
    fn sizes(&self, cipher: &dyn BlockCipher) -> Result<Sizes>;

    fn encrypt(
        &self,
        cipher: &dyn BlockCipher,
        key: &SymmetricKey,
        iv: &[u8],
        pt: &[u8],
    ) -> Result<Vec<u8>>;

    fn decrypt(
        &self,
        cipher: &dyn BlockCipher,
        key: &SymmetricKey,
        iv: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>>;
}

/// Concrete block-cipher mode with the cipher fixed by the algorithm: `aes-256-cbc`,
/// `aes-128-xts`, `aes-kw`, `aes-fpe-ff1`, ... Unlike [`Mode`] it has no `cipher` argument, so it
/// can wrap an upstream mode crate directly without hand-written mode logic.
///
/// Sizes: `key`, `nonce` (the IV, XTS tweak or FPE tweak; `0` = the mode takes none, a non-empty
/// value is then an error) and `block` (the cipher block size in bytes). `encrypt`/`decrypt` map
/// the whole input in one call; lengths a mode cannot handle (not a block multiple without
/// padding, key wrap < 16 bytes, ...) are `Error::InvalidLength`/`InvalidInput`, never padded or
/// truncated silently. Padding is a `[params]` enum. Decryption reports bad padding or a failed
/// key-wrap integrity check as an error; do not expose that distinction on a network (padding
/// oracles): prefer an AEAD.
pub trait BlockMode: Send + Sync {
    fn sizes(&self) -> Sizes;

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>>;

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>>;

    /// Key schedule once (see [`Aead::with_key`]); the default calls `encrypt`/`decrypt` with a copy of the key.
    fn with_key<'a>(&'a self, key: &SymmetricKey) -> Result<Box<dyn BlockModeKeyed + 'a>> {
        check_key_len(self.sizes().key, key)?;
        Ok(Box::new(Rekeyed {
            alg: self,
            key: copy_key(key)?,
        }))
    }
}

/// A [`BlockMode`] bound to one key (`BlockMode::with_key`).
pub trait BlockModeKeyed: Send + Sync {
    /// Same as [`BlockMode::encrypt`] under the bound key.
    fn encrypt(&self, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>>;

    /// Same as [`BlockMode::decrypt`] under the bound key.
    fn decrypt(&self, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>>;

    /// Encrypts `buf` in place. Only for modes whose ciphertext has the plaintext's length (XTS, CTR,
    /// CTS, ...); for any other mode this is `Error::InvalidInput` and `buf` is unchanged. The default
    /// calls `encrypt`; implementations that work in place override it.
    fn encrypt_in_place(&self, nonce: &[u8], buf: &mut [u8]) -> Result<()> {
        let ct = self.encrypt(nonce, buf)?;
        if ct.len() != buf.len() {
            return Err(Error::InvalidInput(
                "encrypt_in_place: this mode changes the length",
            ));
        }
        buf.copy_from_slice(&ct);
        Ok(())
    }

    /// Decrypts `buf` in place (same rules as `encrypt_in_place`).
    fn decrypt_in_place(&self, nonce: &[u8], buf: &mut [u8]) -> Result<()> {
        let pt = self.decrypt(nonce, buf)?;
        if pt.len() != buf.len() {
            return Err(Error::InvalidInput(
                "decrypt_in_place: this mode changes the length",
            ));
        }
        buf.copy_from_slice(&pt);
        Ok(())
    }

    /// Streaming encryption (`encrypt = true`) or decryption of one message under the bound key: the
    /// IV is set once, then each [`CipherStream::update`] continues the chain (as `EVP_EncryptUpdate` /
    /// `EVP_DecryptUpdate` on one OpenSSL context). Only for modes without padding; others, and modes
    /// without a streaming implementation, return `Error::Unsupported`.
    fn stream<'b>(&'b self, nonce: &[u8], encrypt: bool) -> Result<Box<dyn CipherStream + 'b>> {
        let _ = (nonce, encrypt);
        Err(Error::Unsupported)
    }
}

// ---------------------------------------------------------------------------------------
// Asymmetric
// ---------------------------------------------------------------------------------------

/// Key encapsulation mechanism.
///
/// `keygen`/`encaps` have default bodies that draw the declared `seed`/`coins` from the RNG
/// and call the deterministic functions, which is correct whenever the standard defines
/// keygen/encaps as a function of such randomness (ML-KEM, X-Wing, ...). Algorithms without
/// that structure override `keygen`/`encaps` and return `Unsupported` from the `_from_*` ones.
pub trait Kem: Send + Sync {
    /// Sizes: `pk`, `sk`, `ct`, `ss`, `seed` (`0` = none), `coins` (`0` = none).
    fn sizes(&self) -> Sizes;

    /// Deterministic keygen; `seed.len()` must equal `sizes().seed`.
    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)>;

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let seed = draw_seed(rng, self.sizes().seed)?;
        self.keygen_from_seed(&seed)
    }

    /// Deterministic encapsulation; `coins.len()` must equal `sizes().coins`.
    fn encaps_from_coins(&self, pk: &PublicKey, coins: &Seed)
        -> Result<(Ciphertext, SharedSecret)>;

    fn encaps(
        &self,
        pk: &PublicKey,
        rng: &mut dyn EntropySource,
    ) -> Result<(Ciphertext, SharedSecret)> {
        let coins = draw_seed(rng, self.sizes().coins)?;
        self.encaps_from_coins(pk, &coins)
    }

    /// Wrong-length inputs are `Err`. A well-formed but invalid ciphertext follows the
    /// scheme (ML-KEM: implicit rejection returns a pseudorandom secret, never an error).
    fn decaps(&self, sk: &PrivateKey, ct: &Ciphertext) -> Result<SharedSecret>;
}

/// Diffie-Hellman style key agreement (X25519, X448, ECDH, FFDH, CSIDH, ...).
pub trait Kex: Send + Sync {
    /// Sizes: `pk`, `sk`, `ss`, `seed` (`0` = none).
    fn sizes(&self) -> Sizes;

    fn keypair_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)>;

    fn keypair(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let seed = draw_seed(rng, self.sizes().seed)?;
        self.keypair_from_seed(&seed)
    }

    /// Computes the shared secret. Invalid or low-order peer keys and all-zero results are
    /// `Err(InvalidInput)`, never a zero secret. The raw secret is not hashed; the safe layer
    /// feeds it to a KDF.
    fn agree(&self, sk: &PrivateKey, peer_pk: &PublicKey) -> Result<SharedSecret>;

    /// `true` when the agreement itself draws randomness (CTIDH). Such an algorithm answers
    /// `agree` with `Err(Unsupported)`; callers use `agree_with_rng`.
    fn agree_needs_rng(&self) -> bool {
        false
    }

    /// `agree` with a caller-supplied randomness source. Algorithms with a deterministic
    /// agreement do not read `rng`.
    fn agree_with_rng(
        &self,
        sk: &PrivateKey,
        peer_pk: &PublicKey,
        _rng: &mut dyn EntropySource,
    ) -> Result<SharedSecret> {
        self.agree(sk, peer_pk)
    }
}

/// Digital signature (ML-DSA, SLH-DSA, Ed25519, ECDSA, RSA-PSS, ...).
pub trait Sign: Send + Sync {
    /// Sizes: `pk`, `sk`, `sig` (range for DER ECDSA), `seed` (`0` = none), `ctx`
    /// (`0..=n` context-string length; `0` means contexts are unsupported).
    fn sizes(&self) -> Sizes;

    fn keygen_from_seed(&self, seed: &Seed) -> Result<(PublicKey, PrivateKey)>;

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        let seed = draw_seed(rng, self.sizes().seed)?;
        self.keygen_from_seed(&seed)
    }

    /// Signs `msg` with a domain-separation context (FIPS 204 `ctx`, Ed25519ctx/ph). A
    /// non-empty `ctx` on an algorithm with `ctx == 0`, or one longer than `sizes().ctx`, is
    /// an error (never ignored). `rng` supplies signing randomness (hedged ML-DSA, ECDSA k);
    /// deterministic algorithms do not read it. Pre-hash variants are separate algorithm ids.
    fn sign(
        &self,
        sk: &PrivateKey,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Signature>;

    /// `Ok(false)`: well-formed signature that does not verify. `Err`: wrong lengths,
    /// malformed key/signature encoding, or bad `ctx`. Callers treat both as rejection.
    fn verify(&self, pk: &PublicKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<bool>;

    /// A prepared key for many signatures, when the algorithm has work to do once per key (EdDSA
    /// derives its public key from the private seed). `Ok(None)`: nothing to prepare; [`signer`]
    /// then signs with [`Sign::sign`]. An implementation derives everything from `sk` itself and
    /// never takes a public key from the caller: EdDSA with a wrong public key leaks the private key.
    fn signing_key(&self, sk: &PrivateKey) -> Result<Option<Box<dyn SigningKey>>> {
        let _ = sk;
        Ok(None)
    }
}

/// A private key prepared once for repeated signing ([`signer`]), as OpenSSL signs with an
/// `EVP_PKEY` that already holds the public key. The key material is wiped when it is dropped.
pub trait SigningKey: Send + Sync {
    /// Same contract as [`Sign::sign`] under the prepared key.
    fn sign(&self, msg: &[u8], ctx: &[u8], rng: &mut dyn EntropySource) -> Result<Signature>;
}

/// Prepares `sk` for repeated signing with `alg`: the algorithm's own prepared key
/// ([`Sign::signing_key`]) or, when it has none, `alg` with a copy of `sk`. The private-key length
/// is checked here, so a wrong key fails at once and not at the first signature.
pub fn signer(alg: Box<dyn Sign>, sk: &PrivateKey) -> Result<Box<dyn SigningKey>> {
    if let Some(l) = alg.sizes().sk {
        l.check("sk", sk.len())?;
    }
    if let Some(k) = alg.signing_key(sk)? {
        return Ok(k);
    }
    Ok(Box::new(Resigner {
        sk: PrivateKey::from_bytes(sk.as_bytes(), Len::range(0, usize::MAX))?,
        alg,
    }))
}

/// The default prepared key of [`signer`]: the algorithm plus a copy of the private key.
struct Resigner {
    alg: Box<dyn Sign>,
    sk: PrivateKey,
}

impl SigningKey for Resigner {
    fn sign(&self, msg: &[u8], ctx: &[u8], rng: &mut dyn EntropySource) -> Result<Signature> {
        self.alg.sign(&self.sk, msg, ctx, rng)
    }
}

// ---------------------------------------------------------------------------------------
// Randomness
// ---------------------------------------------------------------------------------------

/// Source of random bytes: OS RNG, CPU RNG, jitter entropy, hardware TRNG. Health-test
/// failures are `Error::EntropyFailure`; implementations never return partial or zero fills
/// silently. `Send` but not `Sync`: it has mutable state.
pub trait EntropySource: Send {
    /// Fills all of `out`.
    fn fill(&mut self, out: &mut [u8]) -> Result<()>;
}

/// Deterministic random bit generator (SP 800-90A: CTR_DRBG, HMAC_DRBG, Hash_DRBG, ...).
/// Entropy is always passed in by the caller (the shell reads an [`EntropySource`]), so KAT
/// vectors replay exactly. Implementations zeroize their state on drop and in
/// [`Drbg::uninstantiate`]. `Send` but not `Sync`.
pub trait Drbg: Send {
    /// Sizes: `seed` = required entropy-input length (range), for `instantiate` and `reseed`.
    fn sizes(&self) -> Sizes;

    /// Security strength in bits.
    fn security_strength(&self) -> usize;

    /// Maximum bytes per `generate` call.
    fn max_request_len(&self) -> usize;

    /// Initializes the state (SP 800-90A `Instantiate`: entropy_input, nonce,
    /// personalization_string). `entropy.len()` must be inside `sizes().seed`. The nonce is
    /// passed separately so KAT vectors replay exactly; DRBGs that do not take one (or take it
    /// as part of the entropy) document how they treat it.
    fn instantiate(&mut self, entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Result<()>;

    fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<()>;

    /// Fills all of `out` (non-empty, at most `max_request_len()`). `NotInstantiated` before
    /// `instantiate`; `ReseedRequired` once the reseed interval is exhausted.
    fn generate(&mut self, additional: &[u8], out: &mut [u8]) -> Result<()>;

    /// Zeroizes the state; afterwards `generate` returns `NotInstantiated`.
    fn uninstantiate(&mut self);
}

// ---------------------------------------------------------------------------------------
// Proof of work
// ---------------------------------------------------------------------------------------

/// Proof of work (hashcash, Argon2-based, Equihash, ...). Challenges will carry the full
/// algorithm id and parameters (REBUILD_PLAN.md section 6).
///
/// Difficulty is explicit and bounded by [`Pow::difficulty`]; a value outside it is an error,
/// never clamped. `solve` takes a work cap so a hostile difficulty cannot hang the caller:
/// when the cap is reached without a solution it returns `Error::WorkLimitExceeded`.
pub trait Pow: Send + Sync {
    /// Sizes: `out` = solution length range (bytes).
    fn sizes(&self) -> Sizes;

    /// Inclusive `(min, max)` difficulty this algorithm accepts.
    fn difficulty(&self) -> (u32, u32);

    /// Finds a solution for `challenge` at `difficulty` using at most `max_work` attempts.
    fn solve(&self, challenge: &[u8], difficulty: u32, max_work: u64) -> Result<Vec<u8>>;

    /// `Ok(false)`: well-formed solution that does not meet `difficulty`. `Err`: wrong
    /// difficulty or malformed solution or challenge.
    fn verify(&self, challenge: &[u8], solution: &[u8], difficulty: u32) -> Result<bool>;
}

// ---------------------------------------------------------------------------------------
// Root-only kinds (BRIEF_kinds.md). Never reachable through the safe API or the COSE envelope
// (`Kind::root_only`: the registry refuses them under the safe policy whatever their tier).
// ---------------------------------------------------------------------------------------

/// Public-key encryption (RSA-OAEP, RSA PKCS#1 v1.5, HPKE, ECIES).
///
/// `sizes`: `pk`, `sk`, `ct` (range: ciphertext length), `out` (range: plaintext length) and `ctx`
/// (range: label length, `0` = labels unsupported and a non-empty label is an error).
pub trait Pke: Send + Sync {
    fn sizes(&self) -> Sizes;

    /// Fresh key pair from `rng`. `Unsupported` when the algorithm only encrypts to keys made
    /// elsewhere.
    fn keygen(&self, _rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)> {
        Err(Error::Unsupported)
    }

    /// Encrypts `pt` to `pk`, bound to `label` (OAEP label, HPKE `info`, ECIES shared info).
    /// A plaintext or label outside `sizes()` is an error, never truncated.
    fn encrypt(
        &self,
        pk: &PublicKey,
        pt: &[u8],
        label: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>>;

    /// Wrong length is `Err`. Every other decryption failure (bad padding, bad tag, wrong label,
    /// wrong key) is the same single `Error::AuthenticationFailed`: no oracle, no detail.
    fn decrypt(&self, sk: &PrivateKey, ct: &[u8], label: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

/// Which side of a password-authenticated exchange this party plays. For client/server
/// protocols (SRP, OPAQUE) the initiator is the client and the responder the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PakeRole {
    Initiator,
    Responder,
}

/// One step result of an interactive state machine.
pub enum PakeStep {
    /// Send this message to the peer; continue with the new state.
    Send(Box<dyn PakeState>, Vec<u8>),
    /// Finished: the shared secret and, optionally, a last message the peer still needs.
    Done(SharedSecret, Option<Vec<u8>>),
}

/// State of one party in a PAKE. `step` consumes the state, so a state cannot be reused, and a
/// rejected message is an `Err` that has already dropped (and zeroized) the state.
pub trait PakeState: Send {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<PakeStep>;
}

/// Password-authenticated key exchange (SPAKE2, OPAQUE, SRP, CPace). Interactive.
///
/// `sizes`: `key` (range: password length) and `ss` (shared secret length).
pub trait Pake: Send + Sync {
    fn sizes(&self) -> Sizes;

    /// Begins an exchange. Returns the state and the first message to send; the message is
    /// empty when this role waits for the peer first. `password` outside `sizes().key` is an
    /// error. `context` is bound into the transcript where the protocol supports it.
    fn start(
        &self,
        role: PakeRole,
        password: &[u8],
        context: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<(Box<dyn PakeState>, Vec<u8>)>;
}

/// Stateful hash-based signatures (XMSS, XMSS-MT, LMS, HSS). One-time keys must never be reused.
///
/// `sizes`: `pk`, `sk` (range: serialized state), `sig`, `seed` (`0` = keygen only from `rng`).
/// There is no way to clone a [`StatefulKey`].
pub trait StatefulSign: Send + Sync {
    fn sizes(&self) -> Sizes;

    /// Total number of signatures one key can make.
    fn max_signatures(&self) -> u64;

    /// Signatures this key can still make. `Err` for a malformed key state.
    fn remaining(&self, key: &StatefulKey) -> Result<u64>;

    /// Deterministic keygen; `seed.len()` must equal `sizes().seed`.
    fn keygen_from_seed(&self, _seed: &Seed) -> Result<(PublicKey, StatefulKey)> {
        Err(Error::Unsupported)
    }

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, StatefulKey)> {
        let seed = draw_seed(rng, self.sizes().seed)?;
        self.keygen_from_seed(&seed)
    }

    /// Signs `msg`. The advanced key state is passed to `persist` and must come back `Ok`
    /// before the signature is returned; a `persist` error returns that error (or
    /// `Error::PersistFailed`) and no signature, and `key` keeps its old state. An exhausted
    /// key is `Error::KeyExhausted`. On success `key` holds the advanced state.
    fn sign(
        &self,
        key: &mut StatefulKey,
        msg: &[u8],
        persist: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<Signature>;

    /// `Ok(false)`: well-formed signature that does not verify. `Err`: malformed key or signature.
    fn verify(&self, pk: &PublicKey, msg: &[u8], sig: &Signature) -> Result<bool>;
}

/// Zero-knowledge proof systems (Schnorr proofs, Bulletproofs, SNARKs, STARKs).
///
/// `params`, `statement`, `witness`, `setup` and `proof` are the system's own encodings.
pub trait Zk: Send + Sync {
    /// Public parameters (proving and verifying material) for `params`. Systems with no setup
    /// return a small fixed blob so the same calls work everywhere.
    fn setup(&self, params: &[u8], rng: &mut dyn EntropySource) -> Result<Vec<u8>>;

    /// Proves knowledge of `witness` for `statement`. The glue wipes every copy of `witness`.
    fn prove(
        &self,
        setup: &[u8],
        statement: &[u8],
        witness: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>>;

    /// `Ok(false)`: well-formed proof that does not verify. `Err`: malformed input.
    fn verify(&self, setup: &[u8], statement: &[u8], proof: &[u8]) -> Result<bool>;
}

/// What an interactive threshold session computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThresholdOp {
    /// Distributed key generation: output is this party's key share.
    Dkg,
    /// Threshold signing: `input` is the message, output the signature.
    Sign,
}

/// Parameters of one party's interactive session. `input` may be a key share, so it is wiped
/// on drop, the type is not `Clone`, and `Debug` prints only its length.
pub struct ThresholdSession {
    pub op: ThresholdOp,
    /// This party's id, `1..=n`.
    pub party: u16,
    pub t: u16,
    pub n: u16,
    /// Message to sign, or the party's key share for `Sign`.
    pub input: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for ThresholdSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ThresholdSession")
            .field("op", &self.op)
            .field("party", &self.party)
            .field("t", &self.t)
            .field("n", &self.n)
            .field("input_len", &self.input.len())
            .finish()
    }
}

/// One step result of an interactive threshold session.
pub enum ThresholdStep {
    Send(Box<dyn ThresholdState>, Vec<u8>),
    /// Finished: the output (key share or signature) and an optional last message.
    Done(Zeroizing<Vec<u8>>, Option<Vec<u8>>),
}

/// Same shape as [`PakeState`]: consumed on every step.
pub trait ThresholdState: Send {
    fn step(self: Box<Self>, msg: &[u8]) -> Result<ThresholdStep>;
}

/// Checks `1 <= t <= n <= max_n`.
pub fn check_threshold(t: usize, n: usize, max_n: usize) -> Result<()> {
    if t < 1 || t > n || n > max_n {
        return Err(Error::InvalidInput(
            "threshold needs 1 <= t <= n <= max parties",
        ));
    }
    Ok(())
}

/// Checks a party id is in `1..=n`.
pub fn check_party(party: usize, n: usize) -> Result<()> {
    if party < 1 || party > n {
        return Err(Error::ProtocolAborted("party id outside 1..=n"));
    }
    Ok(())
}

/// Threshold schemes (Shamir, FROST, threshold ECDSA, DKG).
pub trait Threshold: Send + Sync {
    /// Sizes: `key` (secret length), `out` (share length) where fixed; may be empty.
    fn sizes(&self) -> Sizes {
        Sizes::NONE
    }

    /// Largest `n` this scheme accepts.
    fn max_parties(&self) -> usize;

    /// Secret sharing: `t` of `n` shares reconstruct `secret`. `1 <= t <= n <= max_parties()`
    /// is enforced ([`check_threshold`]); `Unsupported` for schemes without plain sharing.
    fn split(
        &self,
        _secret: &[u8],
        _t: usize,
        _n: usize,
        _rng: &mut dyn EntropySource,
    ) -> Result<Vec<Share>> {
        Err(Error::Unsupported)
    }

    /// Reconstructs from shares. Duplicate ids, mixed lengths or too few shares are errors; a
    /// wrong set never silently returns a different secret where the scheme can detect it.
    fn combine(&self, _shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        Err(Error::Unsupported)
    }

    /// Interactive DKG or signing for one party. `party` must be in `1..=n` and `1 <= t <= n`.
    fn start(
        &self,
        _session: &ThresholdSession,
        _rng: &mut dyn EntropySource,
    ) -> Result<(Box<dyn ThresholdState>, Vec<u8>)> {
        Err(Error::Unsupported)
    }
}

/// Operation on ciphertexts. A scheme lists what it supports in [`He::ops`]; any other op is
/// `Error::Unsupported`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeOp {
    Add,
    Sub,
    Mul,
    Neg,
    And,
    Or,
    Xor,
    Not,
}

impl HeOp {
    /// Number of ciphertext operands.
    pub const fn arity(self) -> usize {
        match self {
            HeOp::Neg | HeOp::Not => 1,
            _ => 2,
        }
    }
}

/// Key set of a homomorphic scheme.
pub struct HeKeys {
    /// Decryption key.
    pub secret: PrivateKey,
    /// Encryption key.
    pub public: PublicKey,
    /// Evaluation key (server key, relinearisation keys): public.
    pub eval: PublicKey,
}

/// Homomorphic encryption (TFHE, BFV, BGV, CKKS, Paillier, ...).
pub trait He: Send + Sync {
    /// Operations [`He::eval`] supports.
    fn ops(&self) -> &'static [HeOp];

    /// Generates a key set. `params` is the scheme's own encoding (empty = defaults).
    fn keygen(&self, params: &[u8], rng: &mut dyn EntropySource) -> Result<HeKeys>;

    fn encrypt(
        &self,
        public: &PublicKey,
        pt: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>>;

    fn decrypt(&self, secret: &PrivateKey, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>>;

    /// Applies `op` to `cts` (exactly `op.arity()` operands). An op outside [`He::ops`] is
    /// `Error::Unsupported`; a wrong operand count is `Error::InvalidInput`.
    fn eval(&self, op: HeOp, cts: &[&[u8]], evk: &PublicKey) -> Result<Vec<u8>>;
}

/// Verifiable delay functions (Wesolowski, Pietrzak).
pub trait Vdf: Send + Sync {
    /// Largest delay `t` this instance accepts (the `max_t` cap param); `eval` and `verify`
    /// reject `t == 0` and `t > max_t()` with `Error::ParamOutOfRange("t")`.
    fn max_t(&self) -> u64;

    /// Returns `(output, proof)` after `t` sequential steps on `challenge`.
    fn eval(&self, challenge: &[u8], t: u64) -> Result<(Vec<u8>, Vec<u8>)>;

    /// `Ok(false)`: well-formed proof that does not verify. `Err`: malformed input or bad `t`.
    fn verify(&self, challenge: &[u8], t: u64, output: &[u8], proof: &[u8]) -> Result<bool>;
}

// ---------------------------------------------------------------------------------------
// Prng (non-cryptographic and legacy generators). Root only, always.
// ---------------------------------------------------------------------------------------

/// Seedable deterministic pseudo-random generator that is NOT a cryptographically secure
/// generator: ISAAC, Mersenne Twister, xoshiro, splitmix64, PCG, xorshift, ...
///
/// Reachable through the root API only, whatever tier an algorithm declares (`Kind::root_only`).
/// It exists for reproducible simulation, test data and interoperability with legacy systems;
/// never use its output as key material, nonce, salt or token. A real random source is
/// [`EntropySource`], a standardised deterministic generator is [`Drbg`].
///
/// `sizes`: `seed` (accepted seed lengths: fixed, or a range for generators that take any
/// number of seed words) and `out` (range: bytes one call may produce).
///
/// Stateless one-shot form: [`Prng::generate`] seeds a fresh generator with `seed` and returns
/// the first `out.len()` bytes of its output stream. Word generators emit their words in
/// little-endian byte order, a partial last word is truncated from that stream (documented in
/// each algorithm's `algo.toml`). Same `seed` and length always give the same bytes; a longer
/// request has the shorter one as its prefix.
pub trait Prng: Send + Sync {
    fn sizes(&self) -> Sizes;

    /// `seed.len()` must be inside `sizes().seed` and `out.len()` inside `sizes().out`; a
    /// wrong length is `Error::InvalidLength`, never padded, truncated or defaulted. The
    /// glue zeroizes the generator state before returning.
    fn generate(&self, seed: &[u8], out: &mut [u8]) -> Result<()>;
}

// ---------------------------------------------------------------------------------------
// HashToCurve, Oprf (added 2026-11-10). Root only, always.
// ---------------------------------------------------------------------------------------

/// Hash to an elliptic curve (RFC 9380). Root only. Output is the SEC1 compressed encoding of
/// the point. `sizes`: `out` (encoded point length). `dst` (domain separation tag) must be 1
/// to 255 bytes; a longer or empty tag is an error, it is never silently hashed or defaulted.
pub trait HashToCurve: Send + Sync {
    fn sizes(&self) -> Sizes;

    /// `hash_to_curve` (random oracle, `_RO_` suite).
    fn hash(&self, msg: &[u8], dst: &[u8]) -> Result<Vec<u8>>;

    /// `encode_to_curve` (nonuniform, `_NU_` suite).
    fn encode(&self, msg: &[u8], dst: &[u8]) -> Result<Vec<u8>>;
}

/// Oblivious PRF (RFC 9497 OPRF, VOPRF, POPRF). Root only.
///
/// Stateless form of the three-message protocol. `sizes`: `pk`, `sk`.
/// Client: [`Oprf::blind`] -> (state, blinded element). The state is the blinding scalar and is
/// secret. Server: [`Oprf::evaluate`] -> (evaluated element, proof); the proof is empty in the
/// base mode. Client: [`Oprf::finalize`] checks the proof (verifiable modes) and returns the PRF
/// output. A proof that does not verify is `AuthenticationFailed`.
pub trait Oprf: Send + Sync {
    fn sizes(&self) -> Sizes;

    fn keygen(&self, rng: &mut dyn EntropySource) -> Result<(PublicKey, PrivateKey)>;

    /// `input` must be 1..=65535 bytes (RFC 9497 limit).
    fn blind(
        &self,
        input: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)>;

    /// `info` is the public input of the partially oblivious mode; it must be empty in the other
    /// modes (an error, not ignored).
    fn evaluate(
        &self,
        sk: &PrivateKey,
        blinded: &[u8],
        info: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<(Vec<u8>, Vec<u8>)>;

    fn finalize(
        &self,
        state: &[u8],
        input: &[u8],
        evaluated: &[u8],
        proof: &[u8],
        pk: &PublicKey,
        info: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>>;
}
