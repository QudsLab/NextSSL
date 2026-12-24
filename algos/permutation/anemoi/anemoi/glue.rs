//! Adapter: Anemoi permutation over the BN254 scalar field, one column (l = 1), x^5, 21 rounds -> nextssl `BlockCipher` with an empty key. Source in algo.toml.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey,
};

const BLOCK: usize = 64;

use num_bigint::BigUint;

/// The BN254 scalar field.
const P: &str = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

fn n(h: &str) -> BigUint {
    BigUint::parse_bytes(h.as_bytes(), 16).unwrap_or_default()
}

/// The state: big-endian 32-byte field elements, each below the modulus.
fn load(b: &[u8], p: &BigUint) -> Result<Vec<BigUint>> {
    let s: Vec<_> = b.chunks_exact(32).map(BigUint::from_bytes_be).collect();
    if s.iter().any(|x| x >= p) {
        return Err(Error::InvalidInput(
            "a field element is not below the modulus",
        ));
    }
    Ok(s)
}

fn store(s: &[BigUint], b: &mut [u8]) {
    for (o, x) in b.chunks_exact_mut(32).zip(s) {
        let x = x.to_bytes_be();
        o.fill(0);
        o[32 - x.len()..].copy_from_slice(&x);
    }
}

const RC: [[&str; 2]; 21] = [
    [
        "25",
        "135b52945a13d9aa49b9b57c33cd568ba9ae5ce9ca4a2d06e7f3fbd4c666668c",
    ],
    [
        "1d851aa3a1ad5cfa398a47d33b9c614f0879e1c79891ea5a21ff8ece689f96a9",
        "b9600e2b2bdd62adf15f55c26da154bd4ca3e19ff98c7fc971568d5215b9e2a",
    ],
    [
        "13cf1ad003eda20a5223e28f2b7aaa5d12d6128ac67cd2dd53ecd2b2695ebd9b",
        "13ecfefe27ca58493b421659e9cf5c056f879e613101b95cd0d80c9460ad8bae",
    ],
    [
        "7200ee6f1261ae24b5d9887e7b2955e0e511df646085706304134927f554dd5",
        "3051f6b4575b550151f0a4d11b0bde4c49579bbfa93cfd88cd1c08fa0ad8285f",
    ],
    [
        "1949a1753252aa42804dc3212af703bba8f85b2fb9ed269c87537a8729a9c055",
        "18d262fe1684723d7a37ad0a2b8cce9b28b3a38c63d8d73d868745950bf4fa47",
    ],
    [
        "208e8894681bab57e9469e78383500b5b80787320bf51735e884e0e57760d21d",
        "124d150dd5ca235c52ff9be5db1309e00c4476d05105e0909423822db70ea185",
    ],
    [
        "8042f50d6fde723aa9b666fbaaeb8167846c47f5ae31f113fee0d0d8c59a6be",
        "2e3796b9718260f8a9d4787313e2a4d9619f1550f7b6368c17d40a7ee75792be",
    ],
    [
        "10636a632dfd37321d8db96bf4edb26218ffdbed735817b1251aafbb326e8bf",
        "434ead34c59b1208b4536cfa7b378a6d85d6f7dc613ec33cd23f0cdf2fa97de",
    ],
    [
        "2690def299310b1e5ffd20b0f76b16c4d3a93900dcaccaffcbbba0ab1f5c2981",
        "1ff3dd7d9e9a28afb5fe76bd90d446e6cc7c62e437054d826bd2bdf308736b04",
    ],
    [
        "17caa1a332d82688b206471cbd9c861a0a0c71c421ec35cb382d33f055ec3730",
        "1752085ba9964afe3cbde284d496afaee92dab06f8b99a0287aa3b6c0608cc63",
    ],
    [
        "37021e76044464089e5f4964d1d172947c91f5adc2f36ad36dadd6dd134be6d",
        "25bc8ef554367127acb079907da14304f1a0d4ebd8b4b70c2cf08c56f4f878d9",
    ],
    [
        "11a77f05482b4d24e84fcc06d71704c2e5f9288acca092848bcd318fb80c9f69",
        "23d0b729d2976dc00d2a7275bfaaeaafdac884006d133c4e94896de7014893b9",
    ],
    [
        "1528fb21bda777a250b3d6d0c053f1202aca44fc52ec14b519b056cbba1fcecb",
        "2a55b40fb8b6c0c267b18521e5024a1a6b9f430f852735e2197bb88a09b7e62e",
    ],
    [
        "27b656d33f3dc3b879ac63999d0bed50518bece8ead6a6b1b7b5486962e06889",
        "c2745a06592c06ae9b1b32c591f9760fb9303ce4298f0529c9d0e8f8bfda7f6",
    ],
    [
        "1b624e0ad6dcf65d0887d5fe0ff8a493e37e80fcfb8e667a2c64da2741b90b39",
        "28a22beaca06bdb5d74634cfaeedbfe8f43b2f876b25fdf562b8a9b6f93d9e82",
    ],
    [
        "2ed6144422f782b0c04afff934c27256cfd3ac13541db0b61bcf022b6538d432",
        "1103c859880bfb49b748d6d50647be3825042365676efbd3b964cdecd0599816",
    ],
    [
        "6ae20043bc1c0491bf2d8968b9ef5611b1b261eb5db7038949c3a548da8ec2c",
        "2218448bf89f18f4a64f94b904879ca580e3d088e1ebc0655b15f107c3f95ef",
    ],
    [
        "f7ce6c8772669ffe3124a4b13156a3af7be5c1c094c48141beca658ae794798",
        "1b713066fd2aa6c06be1c510616e13a75b1053f8e703c607ce30e1b55187323b",
    ],
    [
        "88ed0990cd88d6f919086db6f56e4a991d8d44b3a5aebac604f59a07777cead",
        "f69a06f7adc84762053d61221652e79bc0a88c6434b560d10bc6a09164c4762",
    ],
    [
        "1bfd291265bde38f1a6df77b2135d9078c294c7712a210d7963ba41776b5ecd2",
        "17cfb3a1d64d47ac3f859c215023b86e078c782834431b624788cac6c9ed057d",
    ],
    [
        "1caad067047dab936832407ed1e9100039af6bfcb8fd203542971ff514143549",
        "9ae70089ef0f96bb1c2a01831efd655bdf9f7d9c81ca98062918cbf14f699dc",
    ],
];

/// The multiplicative generator (beta) and its inverse (delta).
const G: u32 = 5;
const DELTA: &str = "135b52945a13d9aa49b9b57c33cd568ba9ae5ce9ca4a2d06e7f3fbd4c6666667";
/// 1/5 modulo p - 1.
const D_INV: &str = "26b6a528b427b35493736af8679aad17535cb9d394945a0dcfe7f7a98ccccccd";

fn add_rc(s: &mut [BigUint], rc: &[&str], p: &BigUint) {
    for (x, c) in s.iter_mut().zip(rc) {
        *x = (&*x + n(c)) % p;
    }
}

/// y += x, then x += y.
fn linear(s: &mut [BigUint], p: &BigUint) {
    s[1] = (&s[1] + &s[0]) % p;
    s[0] = (&s[0] + &s[1]) % p;
}

fn permute(b: &mut [u8]) -> Result<()> {
    let p = n(P);
    let mut s = load(b, &p)?;
    for rc in &RC {
        add_rc(&mut s, rc, &p);
        linear(&mut s, &p);
        // the open Flystel
        let x = (&s[0] + &p - &s[1] * &s[1] * G % &p) % &p;
        s[1] = (&s[1] + &p - x.modpow(&n(D_INV), &p)) % &p;
        s[0] = (x + &s[1] * &s[1] * G + n(DELTA)) % &p;
    }
    linear(&mut s, &p);
    store(&s, b);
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
