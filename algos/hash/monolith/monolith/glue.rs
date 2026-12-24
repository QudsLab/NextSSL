//! Adapter: Monolith-64 (Goldilocks, t = 8): 2-to-1 compression of two 32-byte digests (Rust glue over existing primitives) -> nextssl `Hash`. Composition of existing primitives.
//! Sources and byte order: algo.toml.

use nextssl_core::{Error, Hash, Len, Params, Result};

const OUT: Len = Len::fixed(32);
const DATA: Len = Len::fixed(64);

/// The Goldilocks field 2^64 - 2^32 + 1.
const P: u64 = 0xffff_ffff_0000_0001;

fn add(a: u64, b: u64) -> u64 {
    ((u128::from(a) + u128::from(b)) % u128::from(P)) as u64
}

fn mul(a: u64, b: u64) -> u64 {
    (u128::from(a) * u128::from(b) % u128::from(P)) as u64
}

/// Little-endian 8-byte field elements, each below the modulus.
fn load(b: &[u8]) -> Result<Vec<u64>> {
    if b.len() % 8 != 0 {
        return Err(Error::InvalidInput(
            "the message must be whole 8-byte field elements",
        ));
    }
    let v: Vec<u64> = b
        .chunks_exact(8)
        .map(|c| c.iter().rev().fold(0, |v, x| v << 8 | u64::from(*x)))
        .collect();
    if v.iter().any(|x| *x >= P) {
        return Err(Error::InvalidInput(
            "a field element is not below the modulus",
        ));
    }
    Ok(v)
}

fn store(s: &[u64], out: &mut [u8]) {
    for (o, x) in out.chunks_exact_mut(8).zip(s) {
        o.copy_from_slice(&x.to_le_bytes());
    }
}

const RC: [[u64; 8]; 5] = [
    [
        16247657010527959352,
        3507341496370419234,
        12986194972226691144,
        13243872069887723420,
        16468357641549368339,
        6269510718399009150,
        6783020747541032855,
        8294350332713351371,
    ],
    [
        9320936503255354367,
        14251412441843052930,
        17491509512888830897,
        12736700943799519351,
        11596096110565786530,
        16867432666032818301,
        14621838757525000458,
        5309238115328529065,
    ],
    [
        6848259424028922199,
        11536213859200672197,
        12649922143116771506,
        5439448048615575904,
        16291170983163463236,
        16341549610642192450,
        16349921770106162732,
        14943262463155389851,
    ],
    [
        14446932734031609072,
        3735712625733861496,
        1930858825874578566,
        16340179516748881854,
        1920381666062862052,
        17844728832468394559,
        17263012147613388504,
        14537818064995220684,
    ],
    [
        15443225644728171840,
        1533890869557709600,
        11223567746539997113,
        10849671395254288924,
        3257282833733138049,
        11139291983387289124,
        16580220587904809662,
        1722121024065536437,
    ],
];
const ROW: [u64; 8] = [23, 8, 13, 10, 7, 6, 21, 8];

/// The circulant matrix with first row ROW.
fn concrete(s: &[u64]) -> Vec<u64> {
    (0..8)
        .map(|i| (0..8).fold(0, |a, j| add(a, mul(ROW[(j + 8 - i) % 8], s[j]))))
        .collect()
}

/// The byte-wise Bar.
fn bar(x: u64) -> u64 {
    u64::from_le_bytes(
        x.to_le_bytes().map(|b| {
            (b ^ (!b.rotate_left(1) & b.rotate_left(2) & b.rotate_left(3))).rotate_left(1)
        }),
    )
}

/// Input: two digests of four field elements. Output: permutation(a, b)[0..4] + a.
fn run(
    _op: u8,
    _key: &[u8],
    _nonce: &[u8],
    _aad: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let m = load(input)?;
    let mut s = concrete(&m);
    for r in 0..6 {
        for x in &mut s[..4] {
            *x = bar(*x);
        }
        for i in (1..8).rev() {
            s[i] = add(s[i], mul(s[i - 1], s[i - 1]));
        }
        s = concrete(&s);
        if let Some(rc) = RC.get(r) {
            s.iter_mut().zip(rc).for_each(|(x, c)| *x = add(*x, *c));
        }
    }
    let h: Vec<u64> = s.iter().zip(&m).take(4).map(|(a, b)| add(*a, *b)).collect();
    store(&h, out);
    Ok(())
}

struct Impl;

impl Hash for Impl {
    fn output_len(&self) -> usize {
        OUT.min()
    }

    fn digest(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        DATA.check("data", data.len())?;
        if out.len() != OUT.min() {
            return Err(Error::BadOutputLen {
                expected: OUT.min(),
                got: out.len(),
            });
        }
        run(0, &[], &[], &[], data, out)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Hash>> {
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

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let c = new(&Params::new()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 7);
        for v in vectors {
            let m = unhex(v["msg_hex"].as_str().unwrap());
            let want = unhex(v["out_hex"].as_str().unwrap());
            let mut g = vec![0u8; want.len()];
            c.digest(&m, &mut g).unwrap();
            assert_eq!(g, want, "{}", v["id"]);
        }
    }
}
