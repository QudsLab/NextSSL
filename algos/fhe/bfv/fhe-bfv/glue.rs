//! BFV (Brakerski/Fan-Vercauteren, full RNS as in BEHZ) on Microsoft SEAL (commit 61cc4c779e4f), through the NextSSL shim in shim.cpp. Parameters are fixed:
//! ring degree 4096, BFVDefault coefficient modulus (128-bit), 20-bit batching plaintext modulus t = 1032193.
//! Plaintext: at most 4096 slots, each a big-endian u32 below t; missing slots are zero.
//! Decryption returns all 4096 slots. Keys and ciphertexts are SEAL's uncompressed serialisation. Not reviewed for
//! constant time.

use nextssl_core::{
    EntropySource, Error, He, HeKeys, HeOp, Len, Params, PrivateKey, PublicKey, Result, Zeroizing,
};

const SCHEME: core::ffi::c_int = 0;
const SLOTS: usize = 4096;
/// Bytes of one plaintext slot.
const WIDTH: usize = 4;
const KEY_CAP: usize = 4 << 20;
const CT_CAP: usize = 2 << 20;

mod ffi {
    #![allow(unsafe_code)]
    use core::ffi::c_int;
    extern "C" {
        #[link_name = "nextssl__fhe_bfv__nsh_keygen"]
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
        #[link_name = "nextssl__fhe_bfv__nsh_encrypt"]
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
        #[link_name = "nextssl__fhe_bfv__nsh_decrypt"]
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
        #[link_name = "nextssl__fhe_bfv__nsh_eval"]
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

/// Plaintext bytes to the values the shim takes.
fn slots(pt: &[u8]) -> Result<Slots> {
    let v = pt
        .chunks_exact(WIDTH)
        .map(|c| u64::from(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
        .collect();
    Ok((Zeroizing::new(v), Zeroizing::new(Vec::new())))
}

fn bytes(ints: &[u64], _reals: &[f64]) -> Zeroizing<Vec<u8>> {
    let mut o = Zeroizing::new(Vec::with_capacity(SLOTS * WIDTH));
    for &v in ints {
        // Below the 20-bit plaintext modulus.
        o.extend_from_slice(&(v as u32).to_be_bytes());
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

    fn enc(v: &[u32]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_be_bytes()).collect()
    }

    fn dec(b: &[u8]) -> Vec<u32> {
        b.chunks_exact(4)
            .map(|c| u32::from_be_bytes(c.try_into().unwrap()))
            .collect()
    }

    /// Exact arithmetic modulo t, slot by slot.
    #[test]
    fn homomorphic_ops() {
        const T: u64 = 1_032_193;
        let mut rng = Stream(7);
        let k = S.keygen(&[], &mut rng).unwrap();
        let x: Vec<u32> = (0..4096u32).map(|i| (i * 977 + 5) % T as u32).collect();
        let y: Vec<u32> = (0..4096u32).map(|i| (i * 7919 + 11) % T as u32).collect();
        let a = S.encrypt(&k.public, &enc(&x), &mut rng).unwrap();
        let b = S.encrypt(&k.public, &enc(&y), &mut rng).unwrap();
        assert_eq!(dec(&S.decrypt(&k.secret, &a).unwrap()), x);
        for (op, f) in [
            (HeOp::Add, (|p, q| (p + q) % T) as fn(u64, u64) -> u64),
            (HeOp::Sub, |p, q| (p + T - q) % T),
            (HeOp::Mul, |p, q| p * q % T),
        ] {
            let c = S.eval(op, &[&a, &b], &k.eval).unwrap();
            let got = dec(&S.decrypt(&k.secret, &c).unwrap());
            for i in 0..4096 {
                assert_eq!(u64::from(got[i]), f(x[i].into(), y[i].into()), "{op:?} {i}");
            }
        }
        let n = S.eval(HeOp::Neg, &[&a], &k.eval).unwrap();
        let got = dec(&S.decrypt(&k.secret, &n).unwrap());
        assert!((0..4096).all(|i| u64::from(got[i]) == (T - u64::from(x[i])) % T));
        assert!(S.encrypt(&k.public, &enc(&[T as u32]), &mut rng).is_err());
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
