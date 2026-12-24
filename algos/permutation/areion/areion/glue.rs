//! Adapter: Areion-512 permutation (Isobe et al.) -> nextssl `BlockCipher` with an empty key. Source in algo.toml.

use nextssl_core::{BlockCipher, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey};

const BLOCK: usize = 64;

use aes::hazmat::{cipher_round, mix_columns};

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

const RC: [u128; 15] = [
    0x447370032e8a1913d308a385886a3f24,
    0x896c4eec98fa2e08d0319f29223809a4,
    0x6c0ce934cf6654be7713d038e6212845,
    0x170947b5b5d5843fdd507cc9b729acc0,
    0xacb5df98a60b31d11bfb7989d9d51692,
    0x967e266aedafe1b8b7df1ad0db72fd2f,
    0xf76c91b34799a124997f2cf145907cba,
    0x90e67415870d923666c1ef58282e1f80,
    0x58b68e728f74950d7e3d93f4a3fe58a4,
    0xb5595ac21da4547bee4a158258cd8b71,
    0xf085602823b0d1c51360f22a39d5309c,
    0x0e183a60b0dc798eef38dbb8187941ca,
    0x274b31bdc17715d73e8a1eb08b0e9e6c,
    0x94ab55aaf32555e6605c6055da2faf78,
    0xb610ab2a6a39ca554014e86362984857,
];

const ZERO: Block = [0; 16];

fn xor(a: &Block, b: &Block) -> Block {
    let mut r = *a;
    r.iter_mut().zip(b).for_each(|(x, y)| *x ^= y);
    r
}

/// The last AES round (SubBytes, ShiftRows, key): the full round with MixColumns taken back (its fourth power is 1).
fn enc_last(s: &Block, k: &Block) -> Block {
    let mut b = enc(s, &ZERO).into();
    for _ in 0..3 {
        mix_columns(&mut b);
    }
    xor(&b.into(), k)
}

/// The inverse of `enc_last` with a zero key.
fn dec_last(s: &Block) -> Block {
    let mut b = (*s).into();
    // AESDEC with a zero key gives InvMixColumns(InvSubBytes(InvShiftRows)); MixColumns takes the first part back
    aes::hazmat::equiv_inv_cipher_round(&mut b, &ZERO.into());
    mix_columns(&mut b);
    b.into()
}

fn permute(b: &mut [u8]) -> Result<()> {
    let mut x: [Block; 4] = split(b);
    for (r, rc) in RC.iter().enumerate() {
        let [a, b, c, d] = [r % 4, (r + 1) % 4, (r + 2) % 4, (r + 3) % 4];
        x[b] = enc(&x[a], &x[b]);
        x[d] = enc(&x[c], &x[d]);
        x[a] = enc_last(&x[a], &ZERO);
        x[c] = enc(&enc_last(&x[c], &rc.to_be_bytes()), &ZERO);
    }
    x.rotate_right(1);
    b.copy_from_slice(&x.concat());
    Ok(())
}

fn inverse(b: &mut [u8]) -> Result<()> {
    let mut x: [Block; 4] = split(b);
    x.rotate_left(1);
    for (r, rc) in RC.iter().enumerate().rev() {
        let [a, b, c, d] = [r % 4, (r + 1) % 4, (r + 2) % 4, (r + 3) % 4];
        x[a] = dec_last(&x[a]);
        let mut m = x[c].into();
        for _ in 0..3 {
            mix_columns(&mut m);
        }
        x[c] = dec_last(&xor(&dec_last(&m.into()), &rc.to_be_bytes()));
        x[b] = enc(&x[a], &x[b]);
        x[d] = enc(&x[c], &x[d]);
    }
    b.copy_from_slice(&x.concat());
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
