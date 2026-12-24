//! Adapter: Griffin permutation over the BN254 scalar field, t = 3, x^5, 12 rounds -> nextssl `BlockCipher` with an empty key. Source in algo.toml.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey,
};

const BLOCK: usize = 96;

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

const RC: [[&str; 3]; 11] = [
    [
        "2fb30cafdb1f76156dfabf0cd0af4b895e764ac2a84386c9d0d7aed6a7f4eac9",
        "282927892ce324572f19abb14871d2b539a80d8a5800cdb87a81e1697a94b6c9",
        "3d0f3f2711dd59e3d97fc797261300cd3fee33b95cf710a32edf42aa2bc0905",
    ],
    [
        "36a8b3eb9ef35c74ea5a367ed279ee6d043d4ff69817f192c7251b91dcbb03d",
        "2a626d396e7fa8ce8d6339bb37bd48491d56db0c7ac0afb5008a7464d5776a26",
        "cc9dfabbeaef7982543453ea3ac37ef2bfefd35a7e7070aa39b021035852d5b",
    ],
    [
        "2a1951149e2568ab28e972a2ceddc49eff0cae8e1cddcf4b0684a73a1b4ef61b",
        "2d0ff8e9158b2fd7ae3afe01cf09d4ce9ff81e6127e441eb6cbc79d21f22be9e",
        "1cc315b7ea0c1efb538f0c3248a7da062309a9e41af5a555c9ea9e8a10930cb5",
    ],
    [
        "3cb10093ea62fb3f6e5680a128d07112ee566f1b424558f2ec9d86892e13a80",
        "12e7bb50ae7e9e90f1765c073eb61c4be4956c424930233ce497d2722a458868",
        "6b1367547937ae71e2e9b55d2f90c90131f9e6784ce3de0eb314ec748871e7",
    ],
    [
        "1ffff572c53442c58809aeca02287839b11df1420deb0e99fde2baad8b86fa9c",
        "13aefd685e7739f9a8b4ccdbfc5ef9e566149af4d54d6b746058ea44cb422840",
        "1ea6c3ea93fe6f4ed0186941650de76ff94ab0e6e8a583996b67ba026dd2b7a5",
    ],
    [
        "288f120288f9225643de833c5c15e22aadd358132bbdc12c75109048a158c9f4",
        "f638114cd7c781ab299e5233338b00cf2996df962347a00146a22103d9ad91a",
        "14eeca5fa2c18999ea25ddf44237d6ac3cb8757ea452f67e2590a46f7d5b1e4f",
    ],
    [
        "102d1a099e8cd107dc056e72370e340b0316d237b72d99ef6261761f7eb2d61c",
        "ef741fc2fcda50f207c759dbd844a4d630cc0e4062ca80f3ffba2cce2d3f51d",
        "989b9f642485692a1f91a4b207db64f38ae545bf3e0622f3862967d27f563db",
    ],
    [
        "1eb4d812c80ce04784a80c89fbcc5aab89db274c62602bdd30f3223655e6cf8a",
        "124a9400253731facd46e21f41016aed69a79087f81665bc5d29a34e4e924dd",
        "2520bfa6b70e6ba7ad380aaf9015b71983868a9c53e66e685ed6e48692c185a8",
    ],
    [
        "1bd62b5bfa02667ac08d51d9e77bb3ab8dbd19e7a701442a20e23f7d3d6b28b4",
        "1ae2f0d09fffc6bb869ebc639484a7c2084cfa3c1f88a7440713b1b154e5f952",
        "cd06e16a0d570c3799d800d92a25efbd44a795ed5b9114a28f5f869a57d9ba1",
    ],
    [
        "691740e313922521fe8c4843355eff8de0f93d4f62df0fe48755b897881c39",
        "19903aa449fe9c27ee9c8320e6915b50c2822e61ce894be72b47a449c5705762",
        "126e801aae44016a35deceaa3eba6ccc341fa3c2a65ab3d021fcd39abd170e1b",
    ],
    [
        "1b0a98be27b54ac9d5d72b94187c991c1872cb2c7777c0e880f439c133971e8d",
        "1e10a35afda2e5a173d4f3edecf29dacf51d8fac33d6bfb4088cc787ec647605",
        "1793cda85abe2782ea8e911ce92bab59a8c68e0dd561a57b064bb233f109cc57",
    ],
];

const ALPHA: &str = "146ecffb34a66316fae66609f78d1310bc14ad7208082ca7943afebb1da4aa4a";
const BETA: &str = "2b568115d544c7e941eff6ccc935384619b0fb7d2c5ba6c078c34cf81697ee1c";
/// 1/5 modulo p - 1.
const D_INV: &str = "26b6a528b427b35493736af8679aad17535cb9d394945a0dcfe7f7a98ccccccd";

fn pow5(x: &BigUint, p: &BigUint) -> BigUint {
    let y = x * x % p;
    &y * &y % p * x % p
}

fn add_rc(s: &mut [BigUint], rc: &[&str], p: &BigUint) {
    for (x, c) in s.iter_mut().zip(rc) {
        *x = (&*x + n(c)) % p;
    }
}

fn mix(s: &mut [BigUint], p: &BigUint) {
    let q: BigUint = s.iter().sum();
    for x in s {
        *x = (&*x + &q) % p;
    }
}

fn permute(b: &mut [u8]) -> Result<()> {
    let p = n(P);
    let mut s = load(b, &p)?;
    mix(&mut s, &p);
    for r in 0..=RC.len() {
        s[0] = s[0].modpow(&n(D_INV), &p);
        s[1] = pow5(&s[1], &p);
        let l = &s[0] + &s[1];
        s[2] = (&l * &l + n(ALPHA) * &l + n(BETA)) * &s[2] % &p;
        mix(&mut s, &p);
        if let Some(rc) = RC.get(r) {
            add_rc(&mut s, rc, &p);
        }
    }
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
