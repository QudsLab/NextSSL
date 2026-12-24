//! Adapter: RustCrypto `hkdf` + `sha2` (HKDF-SHA384, RFC 5869) -> nextssl `Kdf`.
//!
//! IKM 1..=2^28 bytes (empty refused). Output 1..=12240 bytes (255 * HashLen); asking for more
//! is an error, never a short output. An empty salt means HashLen zero bytes, as in RFC 5869.
//! `extract` returns the 48-byte PRK; `expand` accepts any PRK of at least 48 bytes.

use hkdf::Hkdf;
use nextssl_core::{Error, Kdf, Len, Params, Result, Sizes, SymmetricKey, Zeroize};
use sha2::Sha384;

const IKM_MIN: usize = 1;
const IKM_MAX: usize = 1 << 28;
const OUT_MIN: usize = 1;
const OUT_MAX: usize = 255 * 48;
const PRK_LEN: usize = 48;

struct Impl;

fn check_out(len: usize) -> Result<()> {
    Len::range(OUT_MIN, OUT_MAX).check("out", len)
}

fn expand_into(hk: &Hkdf<Sha384>, info: &[u8], out: &mut [u8]) -> Result<()> {
    hk.expand(info, out).map_err(|_| Error::InvalidLength {
        what: "out",
        got: out.len(),
        min: OUT_MIN,
        max: OUT_MAX,
    })
}

impl Kdf for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(IKM_MIN, IKM_MAX)),
            out: Some(Len::range(OUT_MIN, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    fn derive(&self, ikm: &SymmetricKey, salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(IKM_MIN, IKM_MAX).check("ikm", ikm.len())?;
        check_out(out.len())?;
        let (mut prk, hk) = Hkdf::<Sha384>::extract(Some(salt), ikm.as_bytes());
        prk.as_mut_slice().zeroize();
        expand_into(&hk, info, out)
    }

    fn extract(&self, ikm: &SymmetricKey, salt: &[u8]) -> Result<SymmetricKey> {
        Len::range(IKM_MIN, IKM_MAX).check("ikm", ikm.len())?;
        let (mut prk, _hk) = Hkdf::<Sha384>::extract(Some(salt), ikm.as_bytes());
        let key = SymmetricKey::from_bytes(prk.as_slice(), Len::fixed(PRK_LEN));
        prk.as_mut_slice().zeroize();
        key
    }

    fn expand(&self, prk: &SymmetricKey, info: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(PRK_LEN, IKM_MAX).check("prk", prk.len())?;
        check_out(out.len())?;
        let hk = Hkdf::<Sha384>::from_prk(prk.as_bytes())
            .map_err(|_| Error::Backend("hkdf-sha384 prk setup"))?;
        expand_into(&hk, info, out)
    }
}

/// Registry constructor. HKDF-SHA384 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Kdf>> {
    Ok(Box::new(Impl))
}
