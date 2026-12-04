//! Adapter: bee2 belt-che (STB 34.101.31-2020, CHE mode (authenticated encryption with counter-hash); verbatim C, symbols renamed `nextssl__belt_che__*`) -> nextssl `Aead`.
//! Glue only, no crypto logic. Key 16, 24 or 32 bytes (bee2 expands shorter keys per STB 34.101.31), nonce (iv) 16 bytes,
//! tag 8 bytes; `seal` returns `ciphertext || tag`. Generated wiring, UNTESTED (not yet compiled).

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const NONCE: usize = 16;
const TAG: usize = 8;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__belt_che__shim_seal"]
        pub fn seal(
            key: *const u8,
            keylen: usize,
            iv: *const u8,
            aad: *const u8,
            aadlen: usize,
            pt: *const u8,
            ptlen: usize,
            ct: *mut u8,
            tag: *mut u8,
        ) -> c_int;
        #[link_name = "nextssl__belt_che__shim_open"]
        pub fn open(
            key: *const u8,
            keylen: usize,
            iv: *const u8,
            aad: *const u8,
            aadlen: usize,
            ct: *const u8,
            ctlen: usize,
            tag: *const u8,
            pt: *mut u8,
        ) -> c_int;
    }
}

fn check(key: &SymmetricKey, nonce: &[u8]) -> Result<()> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err(Error::InvalidLength {
            what: "key",
            got: key.len(),
            min: 16,
            max: 32,
        });
    }
    Len::fixed(NONCE).check("nonce", nonce.len())
}

struct A;

impl Aead for A {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::range(16, 32)),
            nonce: Some(Len::fixed(NONCE)),
            tag: Some(Len::fixed(TAG)),
            ..Sizes::NONE
        }
    }

    fn seal(&self, key: &SymmetricKey, nonce: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        check(key, nonce)?;
        let mut out = vec![0u8; pt.len() + TAG];
        let (ct, tag) = out.split_at_mut(pt.len());
        // SAFETY: ct holds pt.len() bytes and tag TAG bytes (what the callee writes); nonce has NONCE bytes (checked);
        // every other pointer comes from a live slice with its length passed alongside; the callee keeps no pointer.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::seal(
                key.as_bytes().as_ptr(),
                key.len(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                pt.as_ptr(),
                pt.len(),
                ct.as_mut_ptr(),
                tag.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(Error::Backend("seal failed"));
        }
        Ok(out)
    }

    fn open(
        &self,
        key: &SymmetricKey,
        nonce: &[u8],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        check(key, nonce)?;
        Len::range(TAG, usize::MAX).check("ciphertext", ct.len())?;
        let (body, tag) = ct.split_at(ct.len() - TAG);
        let mut out = Zeroizing::new(vec![0u8; body.len()]);
        // SAFETY: out holds body.len() bytes (all the callee writes); tag has exactly TAG bytes; nonce NONCE bytes;
        // every other pointer comes from a live slice with its length passed alongside.
        #[allow(unsafe_code)]
        let rc = unsafe {
            ffi::open(
                key.as_bytes().as_ptr(),
                key.len(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                body.as_ptr(),
                body.len(),
                tag.as_ptr(),
                out.as_mut_ptr(),
            )
        };
        match rc {
            0 => Ok(out),
            1 => Err(Error::AuthenticationFailed),
            _ => Err(Error::Backend("open failed")),
        }
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Aead>> {
    Ok(Box::new(A))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// (key, nonce, aad, pt, ct||tag): STB 34.101.31-2020 annex A, extracted from bee2 test/crypto/belt_test.c.
    const KATS: &[(&str, &str, &str, &str, &str)] = &[
        (
            "e9dee72c8f0c0fa62ddb49f46f73964706075316ed247a3739cba38303a98bf6",
            "be32971343fc9a48a02a885f194b09a1",
            "8504fa9d1bb6c7ac252e72c202fdce0d5be3d61217b96181fe6786ad716b890b",
            "b194bac80a08f53b366d008e584a5d",
            "bf3daeaf5d18d2bcc30ea62d2e70a4548622b844123ff7",
        ),
        (
            "92bd9b1ce5d141015445fbc95e4d0ef2682080aa227d642f2687f93490405511",
            "7ecda4d01544af8ca58450bf66d2e88a",
            "c1ab76389fe678caf7c6f860d5bb9c4ff33c657b637c306add4ea7799eb23d31",
            "2babf43eb37b5398a9068f31a3c758b762f44aa9",
            "e12bdc1ae28257ec703fccf095ee8df1c1ab76387d9d4f59d40d197d",
        ),
    ];

    #[test]
    fn known_answers() {
        let a = new(&Params::new()).unwrap();
        for (k, n, ad, pt, ct) in KATS.iter().copied() {
            let k = SymmetricKey::from_bytes(&unhex(k), Len::range(16, 32)).unwrap();
            assert_eq!(
                a.seal(&k, &unhex(n), &unhex(ad), &unhex(pt)).unwrap(),
                unhex(ct)
            );
            assert_eq!(
                &a.open(&k, &unhex(n), &unhex(ad), &unhex(ct)).unwrap()[..],
                &unhex(pt)[..]
            );
        }
    }
}
