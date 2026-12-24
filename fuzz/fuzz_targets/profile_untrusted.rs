#![no_main]
//! Every CommonSSL/TinySSL profile id whose operation takes attacker-controlled input, through the C ABI the
//! products ship: AEAD open, MAC verify, KEM decapsulation, signature verification (stateless and stateful),
//! key agreement with a peer public key, KDF inputs and parameter text, and strict decoding. The list is
//! fuzz/untrusted.txt, generated from profiles/*.toml by tools/assurance.py (its ids are also in fuzz/algos.txt,
//! so the fuzz build links them). Results are not checked against anything: the target finds panics, hangs and
//! out-of-bounds accesses (ASan), and checks that a failed open releases nothing.
use libfuzzer_sys::fuzz_target;
use nextssl_ffi::*;
use std::collections::HashMap;
use std::ffi::CString;
use std::ptr::{null, null_mut};
use std::sync::{Mutex, OnceLock};

const LIST: &str = include_str!("../untrusted.txt");
const CAP: usize = 1 << 16;

fn entries() -> &'static [(&'static str, CString)] {
    static E: OnceLock<Vec<(&'static str, CString)>> = OnceLock::new();
    E.get_or_init(|| {
        LIST.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| l.split_once(' '))
            .map(|(op, id)| (op, CString::new(id.trim()).expect("id without NUL")))
            .collect()
    })
}

/// Splits `data` into `N` parts with one length byte per part (the rest goes to the last part).
fn split<const N: usize>(mut data: &[u8]) -> [&[u8]; N] {
    let mut parts: [&[u8]; N] = [&[]; N];
    for p in parts.iter_mut().take(N.saturating_sub(1)) {
        let Some((&l, rest)) = data.split_first() else {
            return parts;
        };
        let l = usize::from(l).min(rest.len());
        *p = &rest[..l];
        data = &rest[l..];
    }
    if N > 0 {
        parts[N - 1] = data;
    }
    parts
}

fn inp(b: &[u8]) -> NextsslIn {
    NextsslIn {
        ptr: if b.is_empty() { null() } else { b.as_ptr() },
        len: b.len(),
    }
}

fn out(b: &mut [u8]) -> NextsslOut {
    NextsslOut {
        ptr: if b.is_empty() {
            null_mut()
        } else {
            b.as_mut_ptr()
        },
        cap: b.len(),
        len: 0,
    }
}

/// A real key pair per id, made once (the fuzzer could not guess a 3168-byte decapsulation key). `which`:
/// 0 = KEM, 1 = signature, 2 = key exchange. Returns (pk, sk); empty when key generation failed.
fn keypair(which: u8, alg: &CString) -> (Vec<u8>, Vec<u8>) {
    static KEYS: OnceLock<Mutex<HashMap<(u8, CString), (Vec<u8>, Vec<u8>)>>> = OnceLock::new();
    let mut m = KEYS
        .get_or_init(Default::default)
        .lock()
        .expect("key cache");
    m.entry((which, alg.clone()))
        .or_insert_with(|| {
            let (mut pk, mut sk) = (vec![0u8; CAP], vec![0u8; CAP]);
            let (mut po, mut so) = (out(&mut pk), out(&mut sk));
            // SAFETY: `alg` is NUL-terminated; `po`/`so` describe the live vectors `pk`/`sk` of CAP bytes.
            let rc = unsafe {
                match which {
                    0 => nextssl_kem_keygen(alg.as_ptr(), null(), &mut po, &mut so),
                    1 => nextssl_sign_keygen(alg.as_ptr(), null(), &mut po, &mut so),
                    _ => nextssl_kex_keygen(alg.as_ptr(), null(), &mut po, &mut so),
                }
            };
            if rc != NEXTSSL_OK {
                return (Vec::new(), Vec::new());
            }
            pk.truncate(po.len);
            sk.truncate(so.len);
            (pk, sk)
        })
        .clone()
}

/// Parameter text from fuzz bytes, without NUL and without numbers above 3 digits (a fuzzed cost such as
/// `iterations=999999999` is a slow input, not a bug).
fn params(b: &[u8]) -> CString {
    let mut v: Vec<u8> = b.iter().copied().filter(|&c| c != 0).collect();
    let mut run = 0;
    v.retain(|c| {
        run = if c.is_ascii_digit() { run + 1 } else { 0 };
        run <= 3
    });
    CString::new(v).expect("NUL removed")
}

const KEY_LENS: [usize; 6] = [16, 24, 32, 48, 64, 0];

fuzz_target!(|data: &[u8]| {
    let e = entries();
    let [Some(&a), Some(&b)] = [data.first(), data.get(1)] else {
        return;
    };
    let (op, alg) = &e[usize::from(u16::from_le_bytes([a, b])) % e.len()];
    let rest = &data[2..];
    let mut buf = vec![0u8; CAP];
    let mut o = out(&mut buf);
    let none = inp(b"");
    // SAFETY (every call below): `alg` and parameter strings are NUL-terminated CStrings, every NextsslIn points
    // into `data` or a live vector for its length, and `o` describes `buf` (CAP bytes), all alive for the call.
    unsafe {
        match *op {
            "open" => {
                let [k, nonce, aad, ct] = split(rest);
                let kl = KEY_LENS[usize::from(a >> 5) % KEY_LENS.len()];
                let key: Vec<u8> = k
                    .iter()
                    .copied()
                    .cycle()
                    .take(if k.is_empty() { 0 } else { kl })
                    .collect();
                let rc = nextssl_aead_open(
                    alg.as_ptr(),
                    null(),
                    &inp(&key),
                    &inp(nonce),
                    &inp(aad),
                    &inp(ct),
                    &mut o,
                );
                // boundary.rs contract: any error raised while running reports len 0 (BAD_OUTPUT_LEN reports
                // the size it needs and writes nothing).
                if rc != NEXTSSL_OK && rc != NEXTSSL_ERR_BAD_OUTPUT_LEN {
                    assert_eq!(o.len, 0, "failed open released {} bytes", o.len);
                }
            }
            "macverify" => {
                let [k, d, tag] = split(rest);
                nextssl_mac_verify(alg.as_ptr(), null(), &inp(k), &inp(d), &inp(tag));
            }
            "decaps" => {
                let (_, sk) = keypair(0, alg);
                // Fuzzed decapsulation key too when the high bit asks for it (FIPS 203 input checks).
                let sk: &[u8] = if a & 0x80 != 0 { rest } else { &sk };
                nextssl_kem_decaps(alg.as_ptr(), null(), &inp(sk), &inp(rest), &mut o);
            }
            "verify" => {
                let [pk_f, msg, ctx, sig] = split(rest);
                let (pk, _) = keypair(1, alg);
                let pk: &[u8] = if a & 0x80 != 0 { pk_f } else { &pk };
                nextssl_verify_detached(
                    alg.as_ptr(),
                    null(),
                    &inp(pk),
                    &inp(msg),
                    &inp(ctx),
                    &inp(sig),
                );
            }
            "sverify" => {
                let [pk, msg, sig] = split(rest);
                nextssl_root_stateful_verify(alg.as_ptr(), null(), &inp(pk), &inp(msg), &inp(sig));
            }
            "agree" => {
                let (_, sk) = keypair(2, alg);
                nextssl_kex_agree(alg.as_ptr(), null(), &inp(&sk), &inp(rest), &mut o);
            }
            "kdf" => {
                let [p, ikm, salt, info] = split(rest);
                let p = params(p);
                let want = usize::from(b) * 3;
                nextssl_kdf(
                    alg.as_ptr(),
                    p.as_ptr(),
                    &inp(ikm),
                    &inp(salt),
                    &inp(info),
                    want,
                    &mut o,
                );
                nextssl_kdf(
                    alg.as_ptr(),
                    null(),
                    &inp(ikm),
                    &inp(salt),
                    &none,
                    want,
                    &mut o,
                );
            }
            "decode" => {
                nextssl_decode_with(alg.as_ptr(), null(), &inp(rest), &mut o);
            }
            other => panic!("fuzz/untrusted.txt: unknown op {other}"),
        }
    }
});
