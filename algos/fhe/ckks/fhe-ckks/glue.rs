//! CKKS (approximate arithmetic) on Microsoft SEAL (commit 61cc4c779e4f), through the NextSSL shim in shim.cpp. Parameters are fixed:
//! ring degree 8192, coefficient modulus bits {60, 40, 40, 60} (128-bit), scale 2^40.
//! Plaintext: at most 4096 slots, each a finite big-endian IEEE 754 binary64 of magnitude at most 2^19; missing slots are zero.
//! Results are approximate. Multiplication relinearizes and rescales, so its result is one level lower and cannot be
//! added to a fresh ciphertext.
//! Decryption returns all 4096 slots. Keys and ciphertexts are SEAL's uncompressed serialisation. Not reviewed for
//! constant time.

use nextssl_core::{
    EntropySource, Error, He, HeKeys, HeOp, Len, Params, PrivateKey, PublicKey, Result, Zeroizing,
};

const SCHEME: core::ffi::c_int = 1;
const SLOTS: usize = 4096;
/// Bytes of one plaintext slot.
const WIDTH: usize = 8;
const KEY_CAP: usize = 4 << 20;
const CT_CAP: usize = 2 << 20;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__fhe_ckks__nsh_keygen"]
        pub fn keygen(
            scheme: c_int,
            seed: *const u8,
            sk: *mut u8,
            skl: *mut usize,
            pk: *mut u8,
            pkl: *mut usize,
            rk: *mut u8,
            rkl: *mut usize,
        ) -> c_int;
        #[link_name = "nextssl__fhe_ckks__nsh_encrypt"]
        pub fn encrypt(
            scheme: c_int,
            seed: *const u8,
            pk: *const u8,
            pkl: usize,
            ints: *const u64,
            reals: *const f64,
            count: usize,
            ct: *mut u8,
            ctl: *mut usize,
        ) -> c_int;
        #[link_name = "nextssl__fhe_ckks__nsh_decrypt"]
        pub fn decrypt(
            scheme: c_int,
            sk: *const u8,
            skl: usize,
            ct: *const u8,
            ctl: usize,
            ints: *mut u64,
            reals: *mut f64,
            count: usize,
        ) -> c_int;
        #[link_name = "nextssl__fhe_ckks__nsh_eval"]
        pub fn eval(
            scheme: c_int,
            op: c_int,
            a: *const u8,
            al: usize,
            b: *const u8,
            bl: usize,
            rk: *const u8,
            rkl: usize,
            ct: *mut u8,
            ctl: *mut usize,
        ) -> c_int;
    }
}

fn status(r: core::ffi::c_int) -> Result<()> {
    match r {
        0 => Ok(()),
        _ => Err(Error::InvalidInput(
            "Microsoft SEAL rejected a key, ciphertext or value",
        )),
    }
}

fn seed(rng: &mut dyn EntropySource) -> Result<Zeroizing<[u8; 64]>> {
    let mut s = Zeroizing::new([0u8; 64]);
    rng.fill(&mut s[..])?;
    Ok(s)
}

/// Slot values as the shim takes them: integers (BFV) or reals (CKKS).
type Slots = (Zeroizing<Vec<u64>>, Zeroizing<Vec<f64>>);

struct S;

/// Plaintext bytes to the values the shim takes. Values the fixed modulus cannot hold are refused here.
fn slots(pt: &[u8]) -> Result<Slots> {
    let mut v = Zeroizing::new(Vec::with_capacity(pt.len() / WIDTH));
    for c in pt.chunks_exact(WIDTH) {
        let mut b = [0u8; 8];
        b.copy_from_slice(c);
        let x = f64::from_be_bytes(b);
        if !x.is_finite() || x.abs() > f64::from(1u32 << 19) {
            return Err(Error::InvalidInput(
                "a value is not finite or is above 2^19",
            ));
        }
        v.push(x);
    }
    Ok((Zeroizing::new(Vec::new()), v))
}

fn bytes(_ints: &[u64], reals: &[f64]) -> Zeroizing<Vec<u8>> {
    let mut o = Zeroizing::new(Vec::with_capacity(SLOTS * WIDTH));
    for v in reals {
        o.extend_from_slice(&v.to_be_bytes());
    }
    o
}

impl He for S {
    fn ops(&self) -> &'static [HeOp] {
        &[HeOp::Add, HeOp::Sub, HeOp::Neg, HeOp::Mul]
    }

    /// `params` must be empty.
    #[allow(unsafe_code)]
    fn keygen(&self, params: &[u8], rng: &mut dyn EntropySource) -> Result<HeKeys> {
        if !params.is_empty() {
            return Err(Error::InvalidInput("this instance has fixed parameters"));
        }
        let seed = seed(rng)?;
        let mut sk = Zeroizing::new(vec![0u8; KEY_CAP]);
        let (mut pk, mut rk) = (vec![0u8; KEY_CAP], vec![0u8; KEY_CAP]);
        let (mut skl, mut pkl, mut rkl) = (KEY_CAP, KEY_CAP, KEY_CAP);
        // SAFETY: `seed` is 64 readable bytes; each buffer is KEY_CAP writable bytes and its length variable says so;
        // the shim writes at most that and stores the written length.
        status(unsafe {
            ffi::keygen(
                SCHEME,
                seed.as_ptr(),
                sk.as_mut_ptr(),
                &mut skl,
                pk.as_mut_ptr(),
                &mut pkl,
                rk.as_mut_ptr(),
                &mut rkl,
            )
        })?;
        Ok(HeKeys {
            secret: PrivateKey::from_bytes(&sk[..skl], Len::fixed(skl))?,
            public: PublicKey::from_bytes(&pk[..pkl], Len::fixed(pkl))?,
            eval: PublicKey::from_bytes(&rk[..rkl], Len::fixed(rkl))?,
        })
    }

    #[allow(unsafe_code)]
    fn encrypt(
        &self,
        public: &PublicKey,
        pt: &[u8],
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<u8>> {
        if pt.len() % WIDTH != 0 || pt.len() > SLOTS * WIDTH {
            return Err(Error::InvalidInput(
                "the plaintext is not a list of at most 4096 slots",
            ));
        }
        let (ints, reals) = slots(pt)?;
        let seed = seed(rng)?;
        let mut ct = vec![0u8; CT_CAP];
        let mut ctl = CT_CAP;
        let pk = public.as_bytes();
        // SAFETY: `seed` is 64 bytes, `pk` is `pk.len()` readable bytes, `ints` and `reals` each hold `count` values or
        // are not read for this scheme, and `ct` is `ctl` writable bytes.
        status(unsafe {
            ffi::encrypt(
                SCHEME,
                seed.as_ptr(),
                pk.as_ptr(),
                pk.len(),
                ints.as_ptr(),
                reals.as_ptr(),
                pt.len() / WIDTH,
                ct.as_mut_ptr(),
                &mut ctl,
            )
        })?;
        ct.truncate(ctl);
        Ok(ct)
    }

    #[allow(unsafe_code)]
    fn decrypt(&self, secret: &PrivateKey, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let sk = secret.as_bytes();
        let mut ints = Zeroizing::new(vec![0u64; SLOTS]);
        let mut reals = Zeroizing::new(vec![0f64; SLOTS]);
        // SAFETY: `sk` and `ct` are readable for the lengths given; `ints` and `reals` hold SLOTS values each.
        status(unsafe {
            ffi::decrypt(
                SCHEME,
                sk.as_ptr(),
                sk.len(),
                ct.as_ptr(),
                ct.len(),
                ints.as_mut_ptr(),
                reals.as_mut_ptr(),
                SLOTS,
            )
        })?;
        Ok(bytes(&ints, &reals))
    }

    #[allow(unsafe_code)]
    fn eval(&self, op: HeOp, cts: &[&[u8]], evk: &PublicKey) -> Result<Vec<u8>> {
        let code = match op {
            HeOp::Add => 0,
            HeOp::Sub => 1,
            HeOp::Neg => 2,
            HeOp::Mul => 3,
            _ => return Err(Error::Unsupported),
        };
        let (a, b): (&[u8], &[u8]) = match (code, cts) {
            (2, [a]) => (a, &[]),
            (0 | 1 | 3, [a, b]) => (a, b),
            _ => return Err(Error::InvalidInput("wrong number of operands")),
        };
        let rk = evk.as_bytes();
        let mut ct = vec![0u8; CT_CAP];
        let mut ctl = CT_CAP;
        // SAFETY: `a`, `b` and `rk` are readable for the lengths given and `ct` is `ctl` writable bytes.
        status(unsafe {
            ffi::eval(
                SCHEME,
                code,
                a.as_ptr(),
                a.len(),
                b.as_ptr(),
                b.len(),
                rk.as_ptr(),
                rk.len(),
                ct.as_mut_ptr(),
                &mut ctl,
            )
        })?;
        ct.truncate(ctl);
        Ok(ct)
    }
}

/// Registry constructor. No parameters.
pub fn new(_params: &Params) -> Result<Box<dyn He>> {
    Ok(Box::new(S))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic stream (test only).
    struct Stream(u64);
    impl EntropySource for Stream {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for o in out {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *o = (self.0 >> 56) as u8;
            }
            Ok(())
        }
    }

    fn digest(b: &[u8]) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    }

    /// Own reference vectors: keys (and for BFV a ciphertext) from a fixed entropy stream, a regression check only.
    #[test]
    fn kat_json() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        for v in j["vectors"].as_array().unwrap() {
            let mut rng = Stream(v["seed"].as_u64().unwrap());
            let k = S.keygen(&[], &mut rng).unwrap();
            let mut got = vec![
                ("sk_sha256", digest(k.secret.as_bytes())),
                ("pk_sha256", digest(k.public.as_bytes())),
                ("evk_sha256", digest(k.eval.as_bytes())),
            ];
            if v.get("ct_sha256").is_some() {
                let pt = [0, 0, 0, 7, 0, 0, 1, 0];
                let ct = S.encrypt(&k.public, &pt, &mut rng).unwrap();
                assert_eq!(S.decrypt(&k.secret, &ct).unwrap()[..pt.len()], pt);
                got.push(("ct_sha256", digest(&ct)));
            }
            // SEAL samples the secret with std::uniform_int_distribution, whose output the C++ standard leaves open:
            // libstdc++ and MSVC agree on these vectors, libc++ (Apple, wasm32) draws other valid keys.
            if cfg!(any(target_vendor = "apple", target_arch = "wasm32")) {
                continue;
            }
            for (name, value) in got {
                assert_eq!(v[name].as_str(), Some(value.as_str()), "{name}");
            }
        }
    }

    fn enc(v: &[f64]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_be_bytes()).collect()
    }

    fn dec(b: &[u8]) -> Vec<f64> {
        b.chunks_exact(8)
            .map(|c| f64::from_be_bytes(c.try_into().unwrap()))
            .collect()
    }

    /// Approximate arithmetic, slot by slot.
    #[test]
    fn homomorphic_ops() {
        let mut rng = Stream(7);
        let k = S.keygen(&[], &mut rng).unwrap();
        let x: Vec<f64> = (0..4096).map(|i| f64::from(i % 97) * 0.25 - 12.0).collect();
        let y: Vec<f64> = (0..4096).map(|i| f64::from(i % 13) * 0.5 + 1.0).collect();
        let a = S.encrypt(&k.public, &enc(&x), &mut rng).unwrap();
        let b = S.encrypt(&k.public, &enc(&y), &mut rng).unwrap();
        for (op, f) in [
            (HeOp::Add, (|p, q| p + q) as fn(f64, f64) -> f64),
            (HeOp::Sub, |p, q| p - q),
            (HeOp::Mul, |p, q| p * q),
        ] {
            let c = S.eval(op, &[&a, &b], &k.eval).unwrap();
            let got = dec(&S.decrypt(&k.secret, &c).unwrap());
            for i in 0..4096 {
                assert!((got[i] - f(x[i], y[i])).abs() < 1e-3, "{op:?} {i}");
            }
        }
        let n = S.eval(HeOp::Neg, &[&a], &k.eval).unwrap();
        let got = dec(&S.decrypt(&k.secret, &n).unwrap());
        assert!((0..4096).all(|i| (got[i] + x[i]).abs() < 1e-3));
        assert!(S.encrypt(&k.public, &enc(&[f64::NAN]), &mut rng).is_err());
    }

    #[test]
    fn errors() {
        let k = S.keygen(&[], &mut Stream(1)).unwrap();
        assert!(S.keygen(&[1], &mut Stream(1)).is_err());
        assert!(S.encrypt(&k.public, &[0], &mut Stream(2)).is_err());
        let ct = S.encrypt(&k.public, &[], &mut Stream(2)).unwrap();
        assert!(S.decrypt(&k.secret, &ct[1..]).is_err());
        assert!(S.decrypt(&k.secret, &ct[..ct.len() - 1]).is_err());
        assert!(S.eval(HeOp::Add, &[&ct], &k.eval).is_err());
        assert!(S.eval(HeOp::Xor, &[&ct, &ct], &k.eval).is_err());
    }
}
