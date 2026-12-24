//! Adapter: Xoodoo[12] permutation (384 bits, 12 rounds) -> nextssl `BlockCipher` with an empty key. Source in algo.toml.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey,
};

const BLOCK: usize = 48;

/// Round constants of rounds -11..0.
const RC: [u32; 12] = [
    0x58, 0x38, 0x3c0, 0xd0, 0x120, 0x14, 0x60, 0x2c, 0x380, 0xf0, 0x1a0, 0x12,
];

/// Lanes a[4 y + x], little-endian.
fn permute(b: &mut [u8]) -> Result<()> {
    let mut a = [0u32; 12];
    for (a, c) in a.iter_mut().zip(b.chunks_exact(4)) {
        *a = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    for rc in RC {
        let p: [u32; 4] = std::array::from_fn(|x| a[x] ^ a[4 + x] ^ a[8 + x]);
        for (i, v) in a.iter_mut().enumerate() {
            let q = p[(i + 3) % 4];
            *v ^= q.rotate_left(5) ^ q.rotate_left(14);
        }
        let mut w: [u32; 12] = std::array::from_fn(|i| match i / 4 {
            0 => a[i],
            1 => a[4 + (i + 3) % 4],
            _ => a[i].rotate_left(11),
        });
        w[0] ^= rc;
        let c: [u32; 12] = std::array::from_fn(|i| w[i] ^ (!w[(i + 4) % 12] & w[(i + 8) % 12]));
        a = std::array::from_fn(|i| match i / 4 {
            0 => c[i],
            1 => c[i].rotate_left(1),
            _ => c[8 + (i + 2) % 4].rotate_left(8),
        });
    }
    for (c, a) in b.chunks_exact_mut(4).zip(a) {
        c.copy_from_slice(&a.to_le_bytes());
    }
    Ok(())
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

    fn decrypt_block(&self, _block: &mut [u8]) -> Result<()> {
        Err(Error::Unsupported)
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
            assert!(BlockCipher::decrypt_block(&Perm, &k, &mut b).is_err());
        }
        assert!(BlockCipher::encrypt_block(&Perm, &k, &mut [0; BLOCK - 1]).is_err());
    }
}
