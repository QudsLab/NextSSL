//! Adapter: Kuznyechik-CTR-OMAC: record protection of the TLS 1.2 suite TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC (CTR-ACPKM, N = 4096 bytes, and OMAC) (Rust glue over existing primitives) -> nextssl `Aead`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Aead, Error, Len, Params, Result, Sizes, SymmetricKey, Zeroizing};

const KEY: Len = Len::fixed(64);
const NONCE: Len = Len::fixed(8);
const AAD: Len = Len::range(0, 65536);
const TAG: usize = 16;
const DATA: Len = Len::range(0, 262144);

use cmac::{Cmac, Mac};
use kuznyechik::cipher::{BlockCipherEncrypt, KeyInit};
use kuznyechik::Kuznyechik;
use subtle::ConstantTimeEq;

/// Section size of CTR-ACPKM in bytes.
const SECTION: usize = 4096;

fn cipher(key: &[u8]) -> Result<Kuznyechik> {
    Kuznyechik::new_from_slice(key).map_err(|_| Error::Backend("cipher key"))
}

/// CTR with ACPKM key meshing (RFC 8645 section 6.2.2): counter = iv || block number, a new key every SECTION bytes.
fn ctr_acpkm(key: &[u8], iv: &[u8], d: &mut [u8]) -> Result<()> {
    let mut c = cipher(key)?;
    let mut n = [0u8; 16];
    n[..8].copy_from_slice(iv);
    for (i, p) in d.chunks_mut(16).enumerate() {
        if i > 0 && i % (SECTION / 16) == 0 {
            let mut k = Zeroizing::new([0u8; 32]);
            for (j, b) in k.iter_mut().enumerate() {
                *b = 0x80 + j as u8;
            }
            for b in k.chunks_exact_mut(16) {
                let mut x = [0u8; 16];
                x.copy_from_slice(b);
                let mut x = x.into();
                c.encrypt_block(&mut x);
                b.copy_from_slice(&x);
            }
            c = cipher(&k[..])?;
        }
        n[8..].copy_from_slice(&(i as u64).to_be_bytes());
        let mut b = n.into();
        c.encrypt_block(&mut b);
        p.iter_mut().zip(b.iter()).for_each(|(x, y)| *x ^= y);
    }
    Ok(())
}

/// Key: K_ENC (32) || K_MAC (32), the per-record TLSTREE keys. Nonce: IV_seq. Associated data: seqnum (8) || the
/// 5-byte plaintext record header. Output: CTR-ACPKM(K_ENC, IV, data || OMAC(K_MAC, aad || data)).
fn run(op: u8, key: &[u8], nonce: &[u8], aad: &[u8], input: &[u8], out: &mut [u8]) -> Result<()> {
    let (ke, km) = key.split_at(32);
    let mac = |d: &[u8]| -> Result<[u8; 16]> {
        let mut m = <Cmac<Kuznyechik> as KeyInit>::new_from_slice(km)
            .map_err(|_| Error::Backend("cmac key"))?;
        m.update(aad);
        m.update(d);
        Ok(m.finalize().into_bytes().into())
    };
    if op == 0 {
        out[..input.len()].copy_from_slice(input);
        out[input.len()..].copy_from_slice(&mac(input)?);
        ctr_acpkm(ke, nonce, out)
    } else {
        let mut d = Zeroizing::new(input.to_vec());
        ctr_acpkm(ke, nonce, &mut d)?;
        let (m, t) = d.split_at(out.len());
        if !bool::from(mac(m)?[..].ct_eq(t)) {
            return Err(Error::AuthenticationFailed);
        }
        out.copy_from_slice(m);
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
        assert!(vectors.len() >= 15);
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
