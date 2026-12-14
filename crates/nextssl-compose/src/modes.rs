//! `cbc`, `ecb`, `cfb`, `cfb8`, `ofb`, `ctr` and `cts` over the block cipher chosen by name, each
//! the upstream RustCrypto crate of the same name (`cfb-mode` for `cfb`). Same rules as the
//! concrete `aes-*-cbc` ids: `padding` is `none` (default; data must be a block multiple) or
//! `pkcs7` for CBC and ECB. CFB, CFB8, OFB and CTR are stream modes (no params). CTR increments
//! the whole block as one big-endian counter (128-bit for 16-byte blocks, 64-bit for 8-byte
//! blocks), as OpenSSL and NIST SP 800-38A do. CTS (`cts`) is CBC with ciphertext stealing,
//! param `variant` = `cs1` (default, as OpenSSL), `cs2` or `cs3` (NIST SP 800-38A addendum);
//! input must be at least one block. These give confidentiality only.

use crate::mac::cipher_dims;
use cbc::cipher::block_padding::{NoPadding, Pkcs7};
use cbc::cipher::typenum::{U16, U8};
use cbc::cipher::{
    BlockModeDecrypt, BlockModeEncrypt, BlockSizeUser, KeyInit, KeyIvInit, StreamCipher,
    StreamCipherCoreWrapper,
};
use cts::{Decrypt as _, Encrypt as _};
use nextssl_core::{
    BlockMode, Error, Len, ParamSpec, ParamType, Params, Result, Sizes, SymmetricKey, Zeroizing,
};

const PADDINGS: &[&str] = &["none", "pkcs7"];

pub const PADDING_PARAM: [ParamSpec; 1] = [ParamSpec {
    name: "padding",
    ty: ParamType::Enum(PADDINGS),
    min: 0,
    max: 0,
    required: false,
    default: Some(0),
}];

const CTS_VARIANTS: &[&str] = &["cs1", "cs2", "cs3"];

pub const CTS_PARAM: [ParamSpec; 1] = [ParamSpec {
    name: "variant",
    ty: ParamType::Enum(CTS_VARIANTS),
    min: 0,
    max: 0,
    required: false,
    default: Some(0),
}];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Which {
    Cbc,
    Ecb,
    Cfb,
    Cfb8,
    Ofb,
    Ctr,
    Cts,
}

impl Which {
    /// Stream modes: any length, no padding.
    fn is_stream(self) -> bool {
        matches!(self, Which::Cfb | Which::Cfb8 | Which::Ofb | Which::Ctr)
    }
}

/// Counter width per block size: the whole block is the counter.
trait CtrWidth {
    type F;
}
impl CtrWidth for U16 {
    type F = ctr::flavors::Ctr128BE;
}
impl CtrWidth for U8 {
    type F = ctr::flavors::Ctr64BE;
}
type Ctr<C> =
    StreamCipherCoreWrapper<ctr::CtrCore<C, <<C as BlockSizeUser>::BlockSize as CtrWidth>::F>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cts {
    Cs1,
    Cs2,
    Cs3,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Padding {
    None,
    Pkcs7,
}

pub struct CipherMode {
    which: Which,
    cipher: &'static str,
    block: usize,
    key: usize,
    padding: Padding,
    cts: Cts,
}

impl CipherMode {
    pub fn new(which: Which, cipher: &'static str, params: &Params) -> Result<Self> {
        let specs: &[ParamSpec] = match which {
            Which::Cbc | Which::Ecb => &PADDING_PARAM,
            Which::Cts => &CTS_PARAM,
            _ => &[],
        };
        let p = params.validate(specs)?;
        let padding = match p.get_str("padding") {
            None | Some("none") => Padding::None,
            Some("pkcs7") => Padding::Pkcs7,
            Some(_) => return Err(Error::ParamOutOfRange("padding")),
        };
        let cts = match p.get_str("variant") {
            None | Some("cs1") => Cts::Cs1,
            Some("cs2") => Cts::Cs2,
            Some("cs3") => Cts::Cs3,
            Some(_) => return Err(Error::ParamOutOfRange("variant")),
        };
        let (block, key) = cipher_dims(cipher)?;
        Ok(Self {
            which,
            cipher,
            block,
            key,
            padding,
            cts,
        })
    }

    fn nonce_len(&self) -> usize {
        if self.which == Which::Ecb {
            0
        } else {
            self.block
        }
    }

    fn check(&self, key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
        Len::fixed(self.key).check("key", key.len())?;
        Len::fixed(self.nonce_len()).check("nonce", nonce.len())
    }

    fn check_block_multiple(&self, len: usize) -> Result<()> {
        if self.which == Which::Cts {
            if len < self.block {
                return Err(Error::InvalidInput(
                    "cts: data must be at least one block long",
                ));
            }
            return Ok(());
        }
        if self.padding == Padding::None && !self.which.is_stream() && len % self.block != 0 {
            return Err(Error::InvalidInput(
                "data is not a multiple of the block size (padding = none)",
            ));
        }
        Ok(())
    }
}

impl BlockMode for CipherMode {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(self.key)),
            nonce: Some(Len::fixed(self.nonce_len())),
            block: Some(Len::fixed(self.block)),
            ..Sizes::NONE
        }
    }

    fn encrypt(&self, key: &SymmetricKey, nonce: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        self.check(key, nonce)?;
        self.check_block_multiple(pt.len())?;
        let k = key.as_bytes();
        match self.which {
            Which::Cbc => with_cipher!(self.cipher, C => {
                let e = cbc::Encryptor::<C>::new_from_slices(k, nonce)
                    .map_err(|_| Error::Backend("cbc key/iv setup"))?;
                Ok(match self.padding {
                    Padding::None => e.encrypt_padded_vec::<NoPadding>(pt),
                    Padding::Pkcs7 => e.encrypt_padded_vec::<Pkcs7>(pt),
                })
            }),
            Which::Ecb => with_cipher!(self.cipher, C => {
                let e = ecb::Encryptor::<C>::new_from_slice(k)
                    .map_err(|_| Error::Backend("ecb key setup"))?;
                Ok(match self.padding {
                    Padding::None => e.encrypt_padded_vec::<NoPadding>(pt),
                    Padding::Pkcs7 => e.encrypt_padded_vec::<Pkcs7>(pt),
                })
            }),
            Which::Cfb => with_cipher!(self.cipher, C => {
                let mut e = cfb_mode::BufEncryptor::<C>::new_from_slices(k, nonce)
                    .map_err(|_| Error::Backend("cfb key/iv setup"))?;
                let mut buf = pt.to_vec();
                e.encrypt(&mut buf);
                Ok(buf)
            }),
            Which::Cfb8 => with_cipher!(self.cipher, C => {
                let mut e = cfb8::Encryptor::<C>::new_from_slices(k, nonce)
                    .map_err(|_| Error::Backend("cfb8 key/iv setup"))?;
                let mut buf = pt.to_vec();
                e.encrypt(&mut buf);
                Ok(buf)
            }),
            Which::Ofb => with_cipher!(self.cipher, C => {
                let mut buf = pt.to_vec();
                ofb::Ofb::<C>::new_from_slices(k, nonce)
                    .map_err(|_| Error::Backend("ofb key/iv setup"))?
                    .apply_keystream(&mut buf);
                Ok(buf)
            }),
            Which::Ctr => with_cipher!(self.cipher, C => {
                let mut buf = pt.to_vec();
                Ctr::<C>::new_from_slices(k, nonce)
                    .map_err(|_| Error::Backend("ctr key/iv setup"))?
                    .try_apply_keystream(&mut buf)
                    .map_err(|_| Error::InvalidInput("ctr: counter would wrap"))?;
                Ok(buf)
            }),
            Which::Cts => with_cipher!(self.cipher, C => {
                let mut buf = pt.to_vec();
                match self.cts {
                    Cts::Cs1 => cts::CbcCs1::<C>::new_from_slices(k, nonce)
                        .map_err(|_| Error::Backend("cts key/iv setup"))?
                        .encrypt(&mut buf),
                    Cts::Cs2 => cts::CbcCs2::<C>::new_from_slices(k, nonce)
                        .map_err(|_| Error::Backend("cts key/iv setup"))?
                        .encrypt(&mut buf),
                    Cts::Cs3 => cts::CbcCs3::<C>::new_from_slices(k, nonce)
                        .map_err(|_| Error::Backend("cts key/iv setup"))?
                        .encrypt(&mut buf),
                }
                .map_err(|_| Error::InvalidInput("cts: data must be at least one block long"))?;
                Ok(buf)
            }),
        }
    }

    fn decrypt(&self, key: &SymmetricKey, nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.check(key, nonce)?;
        if self.which == Which::Cts && ct.len() < self.block {
            return Err(Error::InvalidInput(
                "cts: data must be at least one block long",
            ));
        }
        if matches!(self.which, Which::Cbc | Which::Ecb) && ct.len() % self.block != 0 {
            return Err(Error::InvalidInput(
                "ciphertext is not a whole number of blocks",
            ));
        }
        let k = key.as_bytes();
        let mut buf = Zeroizing::new(ct.to_vec());
        let n = match self.which {
            Which::Cbc => with_cipher!(self.cipher, C => {
                let d = cbc::Decryptor::<C>::new_from_slices(k, nonce)
                    .map_err(|_| Error::Backend("cbc key/iv setup"))?;
                match self.padding {
                    Padding::None => d.decrypt_padded::<NoPadding>(&mut buf).map(|b| b.len()),
                    Padding::Pkcs7 => d.decrypt_padded::<Pkcs7>(&mut buf).map(|b| b.len()),
                }
                .map_err(|_| Error::InvalidInput("cbc: invalid padding or length"))
            })?,
            Which::Ecb => with_cipher!(self.cipher, C => {
                let d = ecb::Decryptor::<C>::new_from_slice(k)
                    .map_err(|_| Error::Backend("ecb key setup"))?;
                match self.padding {
                    Padding::None => d.decrypt_padded::<NoPadding>(&mut buf).map(|b| b.len()),
                    Padding::Pkcs7 => d.decrypt_padded::<Pkcs7>(&mut buf).map(|b| b.len()),
                }
                .map_err(|_| Error::InvalidInput("ecb: invalid padding or length"))
            })?,
            Which::Cfb => with_cipher!(self.cipher, C => {
                let mut d = cfb_mode::BufDecryptor::<C>::new_from_slices(k, nonce)
                    .map_err(|_| Error::Backend("cfb key/iv setup"))?;
                d.decrypt(&mut buf);
                Ok(buf.len())
            })?,
            Which::Cfb8 => with_cipher!(self.cipher, C => {
                let mut d = cfb8::Decryptor::<C>::new_from_slices(k, nonce)
                    .map_err(|_| Error::Backend("cfb8 key/iv setup"))?;
                d.decrypt(&mut buf);
                Ok(buf.len())
            })?,
            Which::Ofb => with_cipher!(self.cipher, C => {
                ofb::Ofb::<C>::new_from_slices(k, nonce)
                    .map_err(|_| Error::Backend("ofb key/iv setup"))?
                    .apply_keystream(&mut buf);
                Ok(buf.len())
            })?,
            Which::Ctr => with_cipher!(self.cipher, C => {
                Ctr::<C>::new_from_slices(k, nonce)
                    .map_err(|_| Error::Backend("ctr key/iv setup"))?
                    .try_apply_keystream(&mut buf)
                    .map_err(|_| Error::InvalidInput("ctr: counter would wrap"))?;
                Ok(buf.len())
            })?,
            Which::Cts => with_cipher!(self.cipher, C => {
                match self.cts {
                    Cts::Cs1 => cts::CbcCs1::<C>::new_from_slices(k, nonce)
                        .map_err(|_| Error::Backend("cts key/iv setup"))?
                        .decrypt(&mut buf),
                    Cts::Cs2 => cts::CbcCs2::<C>::new_from_slices(k, nonce)
                        .map_err(|_| Error::Backend("cts key/iv setup"))?
                        .decrypt(&mut buf),
                    Cts::Cs3 => cts::CbcCs3::<C>::new_from_slices(k, nonce)
                        .map_err(|_| Error::Backend("cts key/iv setup"))?
                        .decrypt(&mut buf),
                }
                .map_err(|_| Error::InvalidInput("cts: data must be at least one block long"))?;
                Ok(buf.len())
            })?,
        };
        buf.truncate(n);
        Ok(buf)
    }
}
