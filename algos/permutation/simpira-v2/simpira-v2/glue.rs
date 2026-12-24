//! Adapter: Simpira v2 permutation with b = 2 (256 bits, 15 rounds) -> nextssl `BlockCipher` with an empty key. Source in algo.toml.

use nextssl_core::{BlockCipher, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey};

const BLOCK: usize = 32;

use aes::hazmat::cipher_round;

type Block = [u8; 16];

/// One AES round (AESENC).
fn enc(s: &Block, k: &Block) -> Block {
    let mut b = (*s).into();
    cipher_round(&mut b, &(*k).into());
    b.into()
}

fn split<const N: usize>(b: &[u8]) -> [Block; N] {
    let mut s = [[0u8; 16]; N];
    s.iter_mut()
        .zip(b.chunks_exact(16))
        .for_each(|(s, c)| s.copy_from_slice(c));
    s
}

/// Round c: x[c mod 2] ^= F(x[1 - c mod 2]); every round is its own inverse.
fn rounds(b: &mut [u8], order: impl Iterator<Item = u32>) -> Result<()> {
    let mut x: [Block; 2] = split(b);
    for c in order {
        let mut k = [0u8; 16];
        for (k, v) in k.chunks_exact_mut(4).zip([0x02, 0x12, 0x22, 0x32]) {
            k.copy_from_slice(&(c ^ v).to_le_bytes());
        }
        let i = (c % 2) as usize;
        x[i] = enc(&enc(&x[1 - i], &k), &x[i]);
    }
    b.copy_from_slice(&x.concat());
    Ok(())
}

fn permute(b: &mut [u8]) -> Result<()> {
    rounds(b, 1..16)
}

fn inverse(b: &mut [u8]) -> Result<()> {
    rounds(b, (1..16).rev())
}

#[derive(Clone, Copy)]
struct Perm;

impl KeyedBlockCipher for Perm {
    fn block_len(&self) -> usize {
        BLOCK
    }

    fn encrypt_block(&self, block: &mut [u8]) -> Result<()> {
        Len::fixed(BLOCK).check("block", block.len())?;
        permute(block)
    }

    fn decrypt_block(&self, block: &mut [u8]) -> Result<()> {
        Len::fixed(BLOCK).check("block", block.len())?;
        inverse(block)
    }
}

impl BlockCipher for Perm {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(0)),
            block: Some(Len::fixed(BLOCK)),
            ..Sizes::NONE
        }
    }

    fn keyed(&self, key: &SymmetricKey) -> Result<Box<dyn KeyedBlockCipher>> {
        Len::fixed(0).check("key", key.len())?;
        Ok(Box::new(*self))
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn BlockCipher>> {
    Ok(Box::new(Perm))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let k = SymmetricKey::from_bytes(&[], Len::fixed(0)).unwrap();
        for v in doc["vectors"].as_array().unwrap() {
            let f = |n: &str| unhex(v[n].as_str().unwrap());
            let mut b = f("pt_hex");
            BlockCipher::encrypt_block(&Perm, &k, &mut b).unwrap();
            assert_eq!(b, f("ct_hex"), "{}", v["id"]);
            BlockCipher::decrypt_block(&Perm, &k, &mut b).unwrap();
            assert_eq!(b, f("pt_hex"));
        }
        assert!(BlockCipher::encrypt_block(&Perm, &k, &mut [0; BLOCK - 1]).is_err());
    }
}
