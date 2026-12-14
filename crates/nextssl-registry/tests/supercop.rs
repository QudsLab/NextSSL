//! SUPERCOP's own test for public-key operations (crypto_kem, crypto_sign, crypto_encrypt), run through the
//! registry and compared with SUPERCOP's published `checksumsmall`.
//!
//! `tools/supercop_try.py` runs SUPERCOP's C harness (try.c + try-anything.c, verbatim) for the symmetric
//! operations through the C ABI. The public-key operations need SUPERCOP's deterministic `randombytes`
//! (knownrandombytes: crypto_rng_chacha20 from an all-zero key), which the C ABI cannot take, so their test loop
//! is followed here line by line instead, with the randomness passed in as the registry's `EntropySource`. This
//! file is test tooling: the checksum and the input generator are SUPERCOP's (try-anything.c, public domain,
//! D. J. Bernstein; TweetNaCl's salsa20 core), and the ChaCha20 of the random generator is the library's own
//! `chacha20-djb`. The C sources this follows are in `tools/supercop/harness/` and
//! `tools/supercop/knownrandombytes.c`.
//!
//! Run: `NEXTSSL_SUPERCOP=1 cargo test -p nextssl-registry --features copyleft,all-heavy --test supercop`.
//! `SUPERCOP_ONLY=id,id` limits the ids, `SUPERCOP_OUT=file` writes one `id result` line per id.
//! Every id listed in `tools/supercop/passed.txt` must still match; newly matching ids are printed.

use nextssl_core::{EntropySource, Params, Signature, SymmetricKey};
use nextssl_registry::{all, instantiate_in, Instance, Policy};
use serde_json::Value as J;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

// ---- try-anything.c, as SUPERCOP has it ----

fn ld32(x: &[u8]) -> u32 {
    u32::from_le_bytes([x[0], x[1], x[2], x[3]])
}

/// TweetNaCl's salsa20 core as try-anything.c uses it: `k` is read as 32 bytes, `inp` as 16.
fn core(inp: &[u8], k: &[u8]) -> [u8; 64] {
    const SIGMA: &[u8; 16] = b"expand 32-byte k";
    let mut x = [0u32; 16];
    for i in 0..4 {
        x[5 * i] = ld32(&SIGMA[4 * i..]);
        x[1 + i] = ld32(&k[4 * i..]);
        x[6 + i] = ld32(&inp[4 * i..]);
        x[11 + i] = ld32(&k[16 + 4 * i..]);
    }
    let y = x;
    let mut w = [0u32; 16];
    for _ in 0..20 {
        for j in 0..4 {
            let mut t = [0u32; 4];
            for m in 0..4 {
                t[m] = x[(5 * j + 4 * m) % 16];
            }
            t[1] ^= t[0].wrapping_add(t[3]).rotate_left(7);
            t[2] ^= t[1].wrapping_add(t[0]).rotate_left(9);
            t[3] ^= t[2].wrapping_add(t[1]).rotate_left(13);
            t[0] ^= t[3].wrapping_add(t[2]).rotate_left(18);
            for m in 0..4 {
                w[4 * j + (j + m) % 4] = t[m];
            }
        }
        x = w;
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&x[i].wrapping_add(y[i]).to_le_bytes());
    }
    out
}

fn salsa20(c: &mut [u8], n: &[u8; 8], k: &[u8]) {
    if c.is_empty() {
        return;
    }
    let mut z = [0u8; 16];
    z[..8].copy_from_slice(n);
    let mut off = 0;
    while c.len() - off >= 64 {
        let x = core(&z, k);
        c[off..off + 64].copy_from_slice(&x);
        let mut u: u32 = 1;
        for b in z.iter_mut().skip(8) {
            u += u32::from(*b);
            *b = u as u8;
            u >>= 8;
        }
        off += 64;
    }
    if off < c.len() {
        let x = core(&z, k);
        let rest = c.len() - off;
        c[off..].copy_from_slice(&x[..rest]);
    }
}

fn increment(n: &mut [u8; 8]) {
    for b in n.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

/// The harness state of one SUPERCOP run (one process there): the test-vector stream and the checksum.
struct Harness {
    tv_n: [u8; 8],
    sum: [u8; 64],
}

impl Harness {
    fn new() -> Self {
        Harness {
            tv_n: [0; 8],
            sum: [0; 64],
        }
    }
    fn testvector(&mut self, x: &mut [u8]) {
        salsa20(x, &self.tv_n, b"generate inputs for test vectors");
        increment(&mut self.tv_n);
    }
    fn myrandom(&mut self) -> u64 {
        let mut x = [0u8; 8];
        self.testvector(&mut x);
        u64::from_le_bytes(x)
    }
    fn checksum(&mut self, mut x: &[u8]) {
        while x.len() >= 16 {
            self.sum = core(&x[..16], &self.sum);
            x = &x[16..];
        }
        let mut block = [0u8; 16];
        block[..x.len()].copy_from_slice(x);
        block[x.len()] = 1;
        self.sum[0] ^= 1;
        self.sum = core(&block, &self.sum);
    }
    fn hex(&self) -> String {
        self.sum[..32].iter().map(|b| format!("{b:02x}")).collect()
    }
    /// `x[myrandom() % len] += 1 + (myrandom() % 255)`: the index is drawn first (as the C compilers that
    /// produced SUPERCOP's checksums evaluate it; the symmetric runs through the C harness confirm the order).
    fn corrupt(&mut self, x: &mut [u8], index_first: bool) {
        let (i, d) = if index_first {
            let i = self.myrandom();
            (i, self.myrandom())
        } else {
            let d = self.myrandom();
            (self.myrandom(), d)
        };
        let i = (i % x.len() as u64) as usize;
        x[i] = x[i].wrapping_add(1 + (d % 255) as u8);
    }
}

// ---- knownrandombytes.c with crypto_rng_chacha20 ----

struct KnownRandom {
    chacha: Box<dyn nextssl_core::StreamCipher>,
    g: [u8; 32],
    r: [u8; 736],
    pos: usize,
}

impl KnownRandom {
    fn new(chacha: Box<dyn nextssl_core::StreamCipher>) -> Self {
        KnownRandom {
            chacha,
            g: [0; 32],
            r: [0; 736],
            pos: 736,
        }
    }
}

impl EntropySource for KnownRandom {
    fn fill(&mut self, out: &mut [u8]) -> nextssl_core::Result<()> {
        for b in out.iter_mut() {
            if self.pos == 736 {
                // crypto_rng(r, g, g): x = ChaCha20(key g, nonce 0)[0..768]; new key x[0..32], output x[32..]
                let mut x = [0u8; 768];
                let key = SymmetricKey::from_bytes(&self.g, nextssl_core::Len::fixed(32))?;
                self.chacha.apply_keystream(&key, &[0u8; 8], &mut x)?;
                self.g.copy_from_slice(&x[..32]);
                self.r.copy_from_slice(&x[32..]);
                self.pos = 0;
            }
            *b = self.r[self.pos];
            self.r[self.pos] = 0;
            self.pos += 1;
        }
        Ok(())
    }
}

// ---- the three test loops (try.c, SMALL: LOOPS 8, MAXTEST_BYTES 128) ----

const LOOPS: usize = 8;
const MAXTEST: u64 = 128;

type R<T> = Result<T, String>;

fn e<E: std::fmt::Display>(what: &'static str) -> impl Fn(E) -> String {
    move |x| format!("{what}: {x}")
}

fn kem(
    k: &dyn nextssl_core::Kem,
    chacha: Box<dyn nextssl_core::StreamCipher>,
    idx: bool,
) -> R<String> {
    let (mut h, mut rng) = (Harness::new(), KnownRandom::new(chacha));
    for _ in 0..LOOPS {
        let (p, s) = k.keygen(&mut rng).map_err(e("keypair"))?;
        h.checksum(p.as_bytes());
        h.checksum(s.as_bytes());
        let (c, key) = k.encaps(&p, &mut rng).map_err(e("enc"))?;
        h.checksum(c.as_bytes());
        h.checksum(key.as_bytes());
        let t = k.decaps(&s, &c).map_err(e("dec"))?;
        if t.as_bytes() != key.as_bytes() {
            return Err("crypto_kem_dec does not match k".into());
        }
        h.checksum(t.as_bytes());
        let mut c = c.as_bytes().to_vec();
        for _ in 0..3 {
            h.corrupt(&mut c, idx);
            let n = c.len();
            let ct = nextssl_core::Ciphertext::from_vec(c.clone(), nextssl_core::Len::fixed(n))
                .map_err(e("ct"))?;
            match k.decaps(&s, &ct) {
                Ok(t) => h.checksum(t.as_bytes()),
                Err(_) => h.checksum(&c),
            }
        }
    }
    Ok(h.hex())
}

fn sign(
    g: &dyn nextssl_core::Sign,
    chacha: Box<dyn nextssl_core::StreamCipher>,
    idx: bool,
    layout: u8,
) -> R<String> {
    let msg_first = layout == 1;
    let (mut h, mut rng) = (Harness::new(), KnownRandom::new(chacha));
    for _ in 0..LOOPS {
        let mlen = (h.myrandom() % (MAXTEST + 1)) as usize;
        let (p, s) = g.keygen(&mut rng).map_err(e("keypair"))?;
        h.checksum(p.as_bytes());
        h.checksum(s.as_bytes());
        let mut m = vec![0u8; mlen];
        h.testvector(&mut m);
        let sig = g.sign(&s, &m, b"", &mut rng).map_err(e("sign"))?;
        let siglen = sig.as_bytes().len();
        let mut sm = Vec::with_capacity(mlen + siglen + 4);
        if layout == 2 {
            // Picnic's crypto_sign: 4-byte little-endian signature length || m || signature
            sm.extend_from_slice(&(siglen as u32).to_le_bytes());
            sm.extend_from_slice(&m);
            sm.extend_from_slice(sig.as_bytes());
        } else if msg_first {
            sm.extend_from_slice(&m);
            sm.extend_from_slice(sig.as_bytes());
        } else {
            sm.extend_from_slice(sig.as_bytes());
            sm.extend_from_slice(&m);
        }
        h.checksum(&sm);
        if !g.verify(&p, &m, b"", &sig).map_err(e("open"))? {
            return Err("crypto_sign_open returns nonzero".into());
        }
        h.checksum(&m);
        for _ in 0..3 {
            h.corrupt(&mut sm, idx);
            let (mm, ss) = if layout == 2 {
                (&sm[4..4 + mlen], &sm[4 + mlen..])
            } else if msg_first {
                (&sm[..mlen], &sm[mlen..])
            } else {
                (&sm[siglen..], &sm[..siglen])
            };
            let forged = Signature::from_vec(ss.to_vec(), nextssl_core::Len::fixed(siglen))
                .map_err(e("sig"))?;
            if g.verify(&p, mm, b"", &forged).unwrap_or(false) && mm != &m[..] {
                return Err("crypto_sign_open allows trivial forgeries".into());
            }
        }
    }
    Ok(h.hex())
}

fn encrypt(x: &dyn nextssl_core::Pke, chacha: Box<dyn nextssl_core::StreamCipher>) -> R<String> {
    let (mut h, mut rng) = (Harness::new(), KnownRandom::new(chacha));
    for _ in 0..LOOPS {
        let mlen = (h.myrandom() % (MAXTEST + 1)) as usize;
        let (p, s) = x.keygen(&mut rng).map_err(e("keypair"))?;
        h.checksum(p.as_bytes());
        h.checksum(s.as_bytes());
        let mut m = vec![0u8; mlen];
        h.testvector(&mut m);
        let c = x.encrypt(&p, &m, b"", &mut rng).map_err(e("encrypt"))?;
        h.checksum(&c);
        let t = x.decrypt(&s, &c, b"").map_err(e("open"))?;
        if t[..] != m[..] {
            return Err("crypto_encrypt_open does not match m".into());
        }
        h.checksum(&t);
    }
    Ok(h.hex())
}

fn chacha() -> Box<dyn nextssl_core::StreamCipher> {
    match instantiate_in(all(), Policy::Any, "chacha20-djb", &Params::new()) {
        Ok(Instance::StreamCipher(c)) => c,
        _ => panic!("chacha20-djb is needed for SUPERCOP's knownrandombytes"),
    }
}

/// Runs one id; tries the orderings SUPERCOP's sources leave open (C evaluation order of the corruption step,
/// signed-message layout) and reports the first that gives the published checksum.
fn run(id: &str, op: &str, want: &str) -> String {
    let a = match all().iter().find(|x| x.id == id) {
        Some(a) => a,
        None => return "no-crate".into(),
    };
    let inst = match instantiate_in(all(), Policy::Any, a.id, &a.smoke_params()) {
        Ok(i) => i,
        Err(x) => return format!("error instantiate: {x}"),
    };
    let mut last = String::new();
    // (corruption index drawn first, signed-message layout: 0 sig||m, 1 m||sig, 2 Picnic's len||m||sig)
    let tries: &[(bool, u8)] = match op {
        "crypto_sign" => &[
            (true, 0),
            (true, 1),
            (true, 2),
            (false, 0),
            (false, 1),
            (false, 2),
        ],
        "crypto_kem" => &[(true, 0), (false, 0)],
        _ => &[(true, 0)],
    };
    for &(idx, layout) in tries {
        let r = match (&inst, op) {
            (Instance::Kem(k), "crypto_kem") => kem(k.as_ref(), chacha(), idx),
            (Instance::Sign(g), "crypto_sign") => sign(g.as_ref(), chacha(), idx, layout),
            (Instance::Pke(x), "crypto_encrypt") => encrypt(x.as_ref(), chacha()),
            _ => return "error kind".into(),
        };
        match r {
            Ok(h) if h == want => {
                return format!(
                    "match{}",
                    ["", " (m||sig)", " (len||m||sig)"][usize::from(layout)]
                );
            }
            Ok(h) => last = format!("mismatch {h}"),
            Err(x) => return format!("error {x}"),
        }
    }
    last
}

#[test]
fn supercop_public_key_checksums() {
    if std::env::var_os("NEXTSSL_SUPERCOP").is_none() {
        eprintln!("NEXTSSL_SUPERCOP not set: skipped");
        return;
    }
    let prims: J = serde_json::from_str(
        &std::fs::read_to_string(root().join("tools/supercop/primitives.json")).unwrap(),
    )
    .unwrap();
    let only: BTreeSet<String> = std::env::var("SUPERCOP_ONLY")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let passed: BTreeSet<String> =
        std::fs::read_to_string(root().join("tools/supercop/passed.txt"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
    let mut todo: Vec<(String, String, String)> = Vec::new();
    for (id, v) in prims.as_object().unwrap() {
        let op = v["op"].as_str().unwrap();
        if !["crypto_kem", "crypto_sign", "crypto_encrypt"].contains(&op) {
            continue;
        }
        if !only.is_empty() && !only.contains(id) {
            continue;
        }
        let want = v["checksumsmall"].as_str().unwrap_or("").to_string();
        todo.push((id.clone(), op.to_string(), want));
    }
    let jobs: usize = std::env::var("SUPERCOP_JOBS")
        .ok()
        .and_then(|j| j.parse().ok())
        .unwrap_or(4);
    let queue = Arc::new(Mutex::new(todo));
    let out = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let mut hs = Vec::new();
    for n in 0..jobs {
        let (queue, out) = (queue.clone(), out.clone());
        hs.push(
            std::thread::Builder::new()
                .name(format!("supercop-{n}"))
                .stack_size(64 << 20)
                .spawn(move || loop {
                    let next = queue.lock().unwrap().pop();
                    let Some((id, op, want)) = next else { break };
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run(&id, &op, &want)
                    }))
                    .unwrap_or_else(|_| "error panic".into());
                    eprintln!("SUPERCOP {id} {r}");
                    out.lock().unwrap().push((id, r));
                })
                .unwrap(),
        );
    }
    for h in hs {
        h.join().unwrap();
    }
    let mut res = out.lock().unwrap().clone();
    res.sort();
    if let Ok(f) = std::env::var("SUPERCOP_OUT") {
        let text: String = res.iter().map(|(i, r)| format!("{i} {r}\n")).collect();
        std::fs::write(f, text).unwrap();
    }
    let ok = res.iter().filter(|(_, r)| r.starts_with("match")).count();
    let lost: Vec<&String> = res
        .iter()
        .filter(|(i, r)| passed.contains(i) && !r.starts_with("match"))
        .map(|(i, _)| i)
        .collect();
    let new: Vec<&String> = res
        .iter()
        .filter(|(i, r)| !passed.contains(i) && r.starts_with("match"))
        .map(|(i, _)| i)
        .collect();
    eprintln!("SUPERCOP public-key: {ok} of {} match", res.len());
    if !new.is_empty() {
        eprintln!("newly matching (add to tools/supercop/passed.txt): {new:?}");
    }
    assert!(
        lost.is_empty(),
        "no longer matching SUPERCOP's checksum: {lost:?}"
    );
}
