//! Registry-level conformance, run over EVERY registered algorithm of EVERY kind:
//!
//! 1. every `[kat] files` entry exists and is valid JSON (and names this algorithm if it says so);
//! 2. the algorithm instantiates through the registry (default params, root policy) and its
//!    instance sizes match the `algo.toml` metadata (`check_sizes`);
//! 3. a generic smoke run per kind uses only metadata-declared sizes (round trip, tamper,
//!    wrong-length rejection);
//! 4. `hash` and `encoding` KAT json files are replayed through the registry.
//!
//! Known-answer vectors of the other kinds (AEAD, KEM, signatures, ...) have per-algorithm
//! formats; they are replayed by each algorithm crate's own tests, which `cargo test
//! --workspace` (CI and `docker/test.sh`) runs. This file proves registration, metadata and
//! cross-kind behaviour, not those vectors.

use nextssl_core::{
    Ciphertext, Error, HeOp, Kind, PakeRole, PakeStep, Params, PrivateKey, PublicKey, Seed,
    SharedSecret, Signature, StatefulKey, SymmetricKey, Value,
};
use nextssl_registry::{
    all, check_sizes, decode_in, encode_in, hash_in, instantiate_in, AlgoInfo, Instance, Policy,
};
use serde_json::Value as J;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// JSON numbers arrive as `Value::U64`; a parameter declared `u32` in algo.toml takes `Value::U32`.
fn typed_params(a: &AlgoInfo, mut p: Params) -> Params {
    for spec in a.params {
        if matches!(spec.ty, nextssl_core::ParamType::U32) {
            if let Some(Value::U64(n)) = p.get(spec.name) {
                let n = u32::try_from(*n).expect("u32 parameter out of range in a KAT file");
                p.set(spec.name, Value::U32(n));
            }
        }
    }
    p
}

fn params_of(v: &J) -> Params {
    let mut p = Params::new();
    if let Some(o) = v.get("params").and_then(J::as_object) {
        for (k, val) in o {
            if let Some(h) = k.strip_suffix("_hex") {
                p.set(h, Value::Bytes(unhex(val.as_str().unwrap())));
            } else if let Some(n) = val.as_u64() {
                p.set(k, Value::U64(n));
            } else {
                p.set(k, Value::Str(val.as_str().unwrap().to_string()));
            }
        }
    }
    p
}

/// Pure Rust but far too slow under Miri (lattice schemes take minutes per keygen). Their
/// instantiate + size checks still run under Miri; the behaviour smoke runs natively, under
/// ASan and in wasm.
#[cfg(miri)]
const MIRI_SLOW: &[&str] = &["ml-dsa-65", "ml-kem-768"];

/// SP 800-208 LMS parameter sets (`lms-{sha256-m24,shake256-m24,shake256-m32}-h*-w8`) too tall to smoke.
const TALL_LMS: &[&str] = &[
    "m24-h15-", "m24-h20-", "m24-h25-", "m32-h15-", "m32-h20-", "m32-h25-",
];

/// Key generation alone outlasts the 900 s per-algorithm limit on every CI runner (CI run 47733652654,
/// linux-x64 and macOS: reported as hangs in every run, so they cost 900 s of a worker each time and
/// never pass). LMS/HSS: the whole tree (2^20 or 2^25 leaves, or two 2^15 trees of w=8 chains) is
/// hashed at key generation. gui-448, gravitysphincsl, less-5*: their own crate tests run the same
/// keygen/sign/verify round trip with a 1800 s limit (ci.yml SLOW list). These instantiate, check
/// sizes and replay published vectors here; the behaviour smoke is left out.
const SMOKE_TOO_SLOW: &[&str] = &[
    // 2^20 leaves: keygen ran past the 900 s smoke limit on CI linux (run 48090105951).
    "lms-sha256-h20-w1",
    "lms-sha256-h20-w2",
    "lms-sha256-h20-w4",
    "lms-sha256-h20-w8",
    "lms-sha256-h25-w1",
    "lms-sha256-h25-w2",
    "lms-sha256-h25-w4",
    "lms-sha256-h25-w8",
    "hss-sha256-h15-h15-w8",
    "gui-448",
    "gravitysphincsl",
    "less-5s-r1",
    "less-5b-r1",
];

/// Deep algorithms: their own crate round trip takes 10 s or more on a CI runner (tools/ci_weights.tsv),
/// so it is an `#[ignore]` deep test there. Here they instantiate and check sizes; the behaviour smoke
/// runs only in a deep run (NEXTSSL_DEEP=1), so the default test pass stays a few minutes per shard.
const DEEP: &[&str] = &[
    "bigquake5",
    "bluegemss192v2",
    "bluegemss256v2",
    "catfish",
    "ctidh-2048",
    "dags5",
    "enhanced-pqsigrm-pqsigrm612-kpqc",
    "enhanced-pqsigrm-pqsigrm613",
    "faest-128s-r1",
    "faest-128s-r2",
    "faest-192f-r1",
    "faest-192f-r2",
    "faest-192s-r1",
    "faest-192s-r2",
    "faest-256f-r1",
    "faest-256f-r2",
    "faest-256s-r1",
    "faest-256s-r2",
    "faest-em-128s-r1",
    "faest-em-128s-r2",
    "faest-em-192f-r1",
    "faest-em-192f-r2",
    "faest-em-192s-r1",
    "faest-em-192s-r2",
    "faest-em-256f-r1",
    "faest-em-256f-r2",
    "faest-em-256s-r1",
    "faest-em-256s-r2",
    "gemss128v2",
    "gemss192v2",
    "gemss256v2",
    "gravitysphincsl",
    "gravitysphincsm",
    "gravitysphincss",
    "guessagain-pke-r1",
    "gui-312",
    "gui-448",
    "less-1b-r1",
    "less-1i-r1",
    "less-1s-r1",
    "less-3b-r1",
    "less-3s-r1",
    "less-400-220-r2",
    "less-548-137-r2",
    "less-548-345-r2",
    "less-5b-r1",
    "less-5s-r1",
    "lms-sha256-m24-h10-w8",
    "lms-shake256-m24-h10-w8",
    "lms-shake256-m32-h10-w8",
    "mceliece-6960119",
    "mceliece-8192128",
    "mceliece-8192128f",
    "mceliece6960119pc",
    "mceliece8192128pc",
    "mersenne-756839",
    "mirath-tcith-1a-short-r2",
    "mirath-tcith-1b-short-r2",
    "mirath-tcith-3a-fast-r2",
    "mirath-tcith-3a-short-r2",
    "mirath-tcith-3b-fast-r2",
    "mirath-tcith-3b-short-r2",
    "mirath-tcith-5a-fast-r2",
    "mirath-tcith-5a-short-r2",
    "mirath-tcith-5b-fast-r2",
    "mirath-tcith-5b-short-r2",
    "mirith-iiia-short",
    "mirith-iiib-short",
    "mirith-va-short",
    "mirith-vb-short",
    "mqom2-cat3-gf2-fast-r5-r2",
    "mqom2-cat3-gf2-short-r3-r2",
    "mqom2-cat3-gf2-short-r5-r2",
    "mqom2-cat3-gf256-short-r3-r2",
    "mqom2-cat3-gf256-short-r5-r2",
    "mqom2-cat5-gf2-fast-r3-r2",
    "mqom2-cat5-gf2-fast-r5-r2",
    "mqom2-cat5-gf2-short-r3-r2",
    "mqom2-cat5-gf2-short-r5-r2",
    "mqom2-cat5-gf256-short-r3-r2",
    "mqom2-cat5-gf256-short-r5-r2",
    "mqqsig192",
    "mqqsig224",
    "mqqsig256",
    "oddmanhattan256",
    "paloma192",
    "paloma256",
    "picnic2l5fs",
    "pqrsa15kem",
    "preon128a",
    "preon128b",
    "preon128c",
    "preon192a",
    "preon192b",
    "preon192c",
    "prov3-r1",
    "qruov-r1-qruov3q7l10v1100m140aes",
    "qruov-r1-qruov5q31l10v1120m120aes",
    "qruov-r1-qruov5q7l10v1490m190aes",
    "rainbow1c",
    "rainbow3c",
    "rainbow4a",
    "rainbow5c",
    "rainbow6a",
    "rainbow6b",
    "ramstakers756839",
    "rlce-kem-256b-r1",
    "ryde1s-r2",
    "ryde3f-r2",
    "ryde3s-r2",
    "ryde5f-r2",
    "ryde5s-r2",
    "slh-dsa-sha2-128s",
    "slh-dsa-sha2-192s",
    "slh-dsa-sha2-256s",
    "slh-dsa-shake-128s",
    "slh-dsa-shake-192s",
    "slh-dsa-shake-256s",
    "sphincs-haraka-128s-r1",
    "sphincs-haraka-192s-r1",
    "sphincs-haraka-192s-robust-r2",
    "sphincs-haraka-192s-simple-r2",
    "sphincs-haraka-256s-r1",
    "sphincs-haraka-256s-robust-r2",
    "sphincs-haraka-256s-simple-r2",
    "sphincs-shake256-192s-r1",
    "sphincs-shake256-192s-robust-r2",
    "sphincss192harakarobust",
    "wave1249-r1",
    "wave1644-r1",
    "xmss-sha2-10-512",
    "xmss-sha2-16-192",
    "xmss-sha2-16-256",
    "xmss-sha2-16-512",
    "xmss-sha2-20-192",
    "xmss-sha2-20-256",
    "xmss-sha2-20-512",
    "xmss-shake-10-256",
    "xmss-shake-10-512",
    "xmss-shake-16-256",
    "xmss-shake-16-512",
    "xmss-shake-20-256",
    "xmss-shake-20-512",
    "xmss-shake256-10-192",
    "xmss-shake256-10-256",
    "xmss-shake256-16-192",
    "xmss-shake256-16-256",
    "xmss-shake256-20-192",
    "xmss-shake256-20-256",
    "xmssmt-sha2-20-2-192",
    "xmssmt-sha2-20-2-256",
    "xmssmt-sha2-20-2-512",
    "xmssmt-sha2-40-2-192",
    "xmssmt-sha2-40-2-256",
    "xmssmt-sha2-40-2-512",
    "xmssmt-sha2-40-4-192",
    "xmssmt-sha2-40-4-256",
    "xmssmt-sha2-40-4-512",
    "xmssmt-sha2-60-3-192",
    "xmssmt-sha2-60-3-256",
    "xmssmt-sha2-60-3-512",
    "xmssmt-sha2-60-6-192",
    "xmssmt-sha2-60-6-256",
    "xmssmt-sha2-60-6-512",
    "xmssmt-shake-20-2-256",
    "xmssmt-shake-20-2-512",
    "xmssmt-shake-40-2-256",
    "xmssmt-shake-40-2-512",
    "xmssmt-shake-40-4-256",
    "xmssmt-shake-40-4-512",
    "xmssmt-shake-60-12-512",
    "xmssmt-shake-60-3-256",
    "xmssmt-shake-60-3-512",
    "xmssmt-shake-60-6-256",
    "xmssmt-shake-60-6-512",
    "xmssmt-shake256-20-2-192",
    "xmssmt-shake256-20-2-256",
    "xmssmt-shake256-40-2-192",
    "xmssmt-shake256-40-2-256",
    "xmssmt-shake256-40-4-192",
    "xmssmt-shake256-40-4-256",
    "xmssmt-shake256-60-3-192",
    "xmssmt-shake256-60-3-256",
    "xmssmt-shake256-60-6-192",
    "xmssmt-shake256-60-6-256",
];

/// Signature schemes whose reference prover needs more memory than a CI runner has (preon256*: over 13 GB measured,
/// see their glue tests). They instantiate, check sizes and run their own keygen test; the sign smoke is left out.
const HUGE_MEMORY: &[&str] = &["preon256a", "preon256b", "preon256c"];

/// Upstream reference that cannot finish a key generation (FIBS: CGLhash overruns its 40-byte key buffer for every
/// input over 40 bytes and loops on strat_Hash); owner decision pending, see docs/p2/HANDOFF.md.
const UPSTREAM_NEVER_ENDS: &[&str] = &["fibs"];

/// Public-key algorithms whose upstream ships no key generation (`keygen` is `Unsupported`): no smoke run.
const NO_KEYGEN: &[&str] = &["pqrsa20kem", "pqrsa25kem", "pqrsa20enc", "pqrsa25enc"];

/// Upstreams that assume a 64-bit `unsigned long` (LP64): on Windows and wasm32 their build.rs compiles nothing
/// and every operation answers `Unsupported` (see their glue.rs). Their own crate test checks exactly that; the
/// smoke run here is skipped and named in the log.
const LP64_ONLY: &[&str] = &["ding-key-exchange-r1", "rollo-iii-192", "rollo-iii-256"];

/// Permutations over a prime field: the state bytes must encode elements below the modulus.
const FIELD_PERM: &[&str] = &[
    "anemoi",
    "gmimc",
    "mimc",
    "griffin",
    "neptune",
    "poseidon",
    "poseidon2",
    "rescue",
];

/// Block ciphers whose upstream publishes no decryption: `decrypt_block` must answer `Unsupported`
/// (never emulated). Their registry KAT vectors carry `"encrypt_only": true`.
const ENCRYPT_ONLY: &[&str] = &[
    "anemoi",
    "gmimc",
    "griffin",
    "neptune",
    "poseidon",
    "poseidon2",
    "rescue",
    "xoodoo",
    "threefish-256-skein1-0",
    "threefish-512-skein1-0",
    "threefish-1024-skein1-0",
    "threefish-256-skein1-2",
    "threefish-512-skein1-2",
    "threefish-1024-skein1-2",
];

fn algos_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../algos")
}

fn is_hash_or_encoding(a: &AlgoInfo) -> bool {
    matches!(a.kind, Kind::Hash | Kind::Encoding)
}

#[test]
fn every_kat_file_exists_and_is_json() {
    let root = algos_dir();
    for a in all() {
        assert!(!a.kat.is_empty(), "{} has no KAT files", a.id);
        for f in a.kat {
            let path = root.join(a.dir).join(f);
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
            let doc: J = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"));
            // Our own format has `vectors`; third-party files (Wycheproof) use their own `algorithm` naming.
            if let (Some(name), true) = (
                doc.get("algorithm").and_then(J::as_str),
                doc.get("vectors").is_some(),
            ) {
                assert_eq!(name, a.id, "{path:?}: algorithm mismatch");
            }
        }
    }
}

/// Algorithms already proven by an earlier passing run whose inputs were bit for bit the same: the
/// algorithm's own sources and KAT files, this crate and everything else the registry tests read
/// (tools/testrun.py, per-algorithm result cache). testrun writes their ids, one per line, to the
/// file named by KAT_DONE_FILE; they are left out of the KAT replay and smoke loops. Unset = none.
/// A named file that cannot be read is an error, never "run nothing" or "run everything" silently.
fn done() -> &'static BTreeSet<String> {
    static DONE: std::sync::OnceLock<BTreeSet<String>> = std::sync::OnceLock::new();
    DONE.get_or_init(|| match std::env::var("KAT_DONE_FILE") {
        Ok(p) if !p.is_empty() => std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("KAT_DONE_FILE {p}: {e}"))
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
        _ => BTreeSet::new(),
    })
}

/// Algorithms whose smoke run (the `..._partN` tests) passed before with bit for bit the same inputs
/// (tools/testrun.py, per-algorithm smoke cache): testrun writes their ids, one per line, to the file
/// named by KAT_SMOKE_DONE_FILE. They are left out of the smoke parts only; the KAT replay and every
/// other test still run them. Each smoke pass prints `[smoke-ok] <id>`, so testrun records it even when
/// another algorithm of the same part fails, hangs or crashes the process. Unset = none; a named file
/// that cannot be read is an error.
fn smoke_done() -> &'static BTreeSet<String> {
    static DONE: std::sync::OnceLock<BTreeSet<String>> = std::sync::OnceLock::new();
    DONE.get_or_init(|| match std::env::var("KAT_SMOKE_DONE_FILE") {
        Ok(p) if !p.is_empty() => std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("KAT_SMOKE_DONE_FILE {p}: {e}"))
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
        _ => BTreeSet::new(),
    })
}

/// KAT_ONLY=id1,id2 (triage aid) runs only those algorithms in the KAT replay and smoke loops
/// (unset = all); algorithms in KAT_DONE_FILE are never run again (see `done`).
fn selected(id: &str) -> bool {
    if done().contains(id) {
        return false;
    }
    match std::env::var("KAT_ONLY") {
        Ok(only) if !only.is_empty() => only.split(',').any(|s| s == id),
        _ => true,
    }
}

/// True unless KAT_ONLY selects a subset; catalog-wide floors (vector, file and kind counts) only
/// make sense for the full catalog. Algorithms in KAT_DONE_FILE still count toward the floors
/// (`done_kat_docs`): they passed with the same inputs, and leaving them out would switch the floors
/// off for every run after the first.
fn full_catalog() -> bool {
    std::env::var("KAT_ONLY").map_or(true, |v| v.is_empty())
}

/// The KAT json documents of the algorithms in KAT_DONE_FILE that `keep` accepts, read but not run:
/// for the catalog-wide floors only.
fn done_kat_docs(keep: impl Fn(&AlgoInfo) -> bool) -> Vec<J> {
    let root = algos_dir();
    let mut docs = Vec::new();
    for a in all().iter().filter(|a| done().contains(a.id) && keep(a)) {
        for f in a.kat {
            let path = root.join(a.dir).join(f);
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
            docs.push(serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path:?}: {e}")));
        }
    }
    docs
}

/// Runs on a WORKER_STACK thread like the smoke parts: some C hash upstreams keep large buffers on
/// the stack, past the 2 MiB libtest thread (CI run 47945595622: SIGSEGV here, while the same
/// algorithms passed inside the 64 MiB smoke workers). A panic is passed on unchanged.
#[test]
fn hash_and_encoding_kats_replay_through_the_registry() {
    #[cfg(not(target_family = "wasm"))]
    std::thread::Builder::new()
        .name("hash-encoding-replay".into())
        .stack_size(WORKER_STACK)
        .spawn(hash_and_encoding_replay)
        .expect("spawn")
        .join()
        .unwrap_or_else(|e| std::panic::resume_unwind(e));
    #[cfg(target_family = "wasm")]
    hash_and_encoding_replay();
}

fn hash_and_encoding_replay() {
    let root = algos_dir();
    let mut total = 0;
    // Triage aid: KAT_SKIP=id1,id2 leaves those algorithms out; KAT_TRACE=1 prints each id.
    let skip = std::env::var("KAT_SKIP").unwrap_or_default();
    for a in all().iter().filter(|a| is_hash_or_encoding(a)) {
        if skip.split(',').any(|s| s == a.id) || !selected(a.id) {
            continue;
        }
        if std::env::var_os("KAT_TRACE").is_some() {
            println!("smoke {}", a.id);
        }
        // Miri cannot execute foreign (C/C++) functions; `AlgoInfo::c_backed` is generated from
        // algo.toml `[upstream]`. Those are covered by the native, ASan/UBSan and wasm runs.
        #[cfg(miri)]
        if a.c_backed {
            continue;
        }
        for f in a.kat {
            let path = root.join(a.dir).join(f);
            let doc: J = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(doc["algorithm"], a.id, "{path:?}: algorithm mismatch");
            for v in doc["vectors"].as_array().expect("vectors") {
                let name = v["id"].as_str().unwrap_or("?");
                let ctx = format!("{} / {f} / {name}", a.id);
                let params = params_of(v);
                match a.kind {
                    Kind::Hash => {
                        let got = hash_in(
                            all(),
                            Policy::Any,
                            a.id,
                            &params,
                            &unhex(v["msg_hex"].as_str().unwrap()),
                        )
                        .unwrap_or_else(|e| panic!("{ctx}: {e}"));
                        assert_eq!(got, unhex(v["out_hex"].as_str().unwrap()), "{ctx}");
                    }
                    _ => {
                        let data = unhex(v["data_hex"].as_str().unwrap());
                        // `text` (ASCII) or `text_hex` (encodings whose output is not plain text)
                        let text = match (v["text"].as_str(), v["text_hex"].as_str()) {
                            (Some(t), _) => t.as_bytes().to_vec(),
                            (None, Some(h)) => unhex(h),
                            _ => panic!("{ctx}: vector has neither text nor text_hex"),
                        };
                        let enc = encode_in(all(), Policy::Any, a.id, &params, &data)
                            .unwrap_or_else(|e| panic!("{ctx}: encode: {e}"));
                        assert_eq!(enc, text, "{ctx}: encode");
                        let dec = decode_in(all(), Policy::Any, a.id, &params, &text)
                            .unwrap_or_else(|e| panic!("{ctx}: decode: {e}"));
                        assert_eq!(dec, data, "{ctx}: decode");
                    }
                }
                total += 1;
            }
            for bad in doc["invalid"].as_array().into_iter().flatten() {
                let text = bad["text"].as_str().unwrap().as_bytes();
                let bad_params = if bad.get("params").is_some() {
                    params_of(bad)
                } else {
                    a.smoke_params()
                };
                assert!(
                    decode_in(all(), Policy::Any, a.id, &bad_params, text).is_err(),
                    "{}: accepted invalid input {:?}",
                    a.id,
                    bad["text"]
                );
                total += 1;
            }
        }
    }
    if full_catalog() {
        let skip = std::env::var("KAT_SKIP").unwrap_or_default();
        for doc in done_kat_docs(|a| is_hash_or_encoding(a) && !skip.split(',').any(|s| s == a.id))
        {
            total += doc["vectors"].as_array().map_or(0, Vec::len)
                + doc["invalid"].as_array().map_or(0, Vec::len);
        }
        assert!(total >= 15, "suspiciously few vectors ran: {total}");
    }
}

/// Test-only deterministic, NON-constant entropy (splitmix64 counter expansion). A constant
/// stream starves rejection-sampling keygens (Classic McEliece, NTRU, P-521) of distinct
/// values. Capped, so a runaway keygen fails with an error instead of looping on zeros.
/// Not a CSPRNG; never use outside tests.
struct StreamEntropy {
    state: u64,
    left: usize,
}

impl nextssl_core::EntropySource for StreamEntropy {
    fn fill(&mut self, out: &mut [u8]) -> nextssl_core::Result<()> {
        if out.len() > self.left {
            return Err(Error::EntropyFailure("test entropy cap reached"));
        }
        self.left -= out.len();
        for chunk in out.chunks_mut(8) {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

fn rng() -> StreamEntropy {
    rng_at(0x5A5A_5A5A_5A5A_5A5A)
}

/// A second, independent stream. Encapsulation must not reuse the key generation's entropy: with
/// identical bytes, quasi-cyclic KEMs (BIKE, LEDAcrypt) sample the error vector equal to the secret
/// key vectors, the syndrome h0*h1 + h1*h0 is zero and decapsulation can never recover it.
fn rng_at(state: u64) -> StreamEntropy {
    StreamEntropy {
        state,
        left: 256 << 20,
    }
}

const ENCAPS_STREAM: u64 = 0xA5A5_A5A5_A5A5_A5A5;

fn flip(mut v: Vec<u8>) -> Vec<u8> {
    let i = v.len() / 2;
    v[i] ^= 1;
    v
}

fn fixed(l: Option<nextssl_core::Len>) -> usize {
    l.and_then(|l| l.as_fixed()).expect("fixed size")
}

/// `preferred` clamped into the declared range; `preferred` itself when nothing is declared.
fn pick(l: Option<nextssl_core::Len>, preferred: usize) -> usize {
    match l {
        Some(l) => preferred.clamp(l.min(), l.max()),
        None => preferred,
    }
}

/// AEADs whose ciphertext is padded to whole 16-byte blocks before the tag.
const PADDED: &[&str] = &["aes-cbc-hmac-sha256", "aes-cbc-hmac-sha512"];

/// Wide-block ciphers wired as a block mode that take exactly one block per call (Mercy: one 4096-bit
/// block under a 768-bit spice); the smoke data is one block instead of two.
const ONE_BLOCK: &[&str] = &["mercy-6"];

/// Signatures stored as raw floating-point coefficients (SOLMAE nist.c copies the fpr arrays of s1, s2): verification
/// rounds them, so flipping a low mantissa bit leaves a valid signature. The one-bit tamper check is skipped; the
/// wrong-message check still runs.
const FLOAT_SIG: &[&str] = &["solmae-512", "solmae-1024"];

/// DSTU 4145 signs the hash as a field element of the curve's degree: a 32-byte input on the 163-bit test curve keeps
/// only 163 bits, so flipping a byte in the dropped part leaves the signature valid (as in the standard). The
/// wrong-message check is skipped; the signature tamper check still runs.
const TRUNC_HASH: &[&str] = &["dstu4145-m163-pb-test"];

/// Schemes whose encryption reads a precomputed dataset that NextSSL does not ship (owner decision 2026-12-04: the
/// upstream generator is included, the generated dataset is optional). Without the dataset encryption must fail
/// with an explicit error; keygen and the error path are checked, the round trip is not.
const DATASET_OPTIONAL: &[&str] = &["guessagain-pke-r1"];

/// AEADs whose upstream decryption is incomplete (JULIUS v1 draft: crypto_aead_decrypt never undoes the involution
/// that encryption applies, so it can never authenticate). Kept as published (tier candidate); seal is checked,
/// open must fail with an explicit error.
const UPSTREAM_NO_DECRYPT: &[&str] = &["julius", "juliusv1draft"];

/// Signers whose upstream verification rejects the upstream's own signatures; signing is checked, verification must
/// not accept. Empty: pqNTRUSign round 1 was here until the sanitizer patches (challenge hash over msg_len bytes,
/// 16-bit packing) made its verification accept its own signatures (CI run 48613292059).
const UPSTREAM_NO_VERIFY: &[&str] = &[];

/// AEAD-shaped constructions without associated data.
/// Ciphers whose ciphertext length is not `len + tag`: they pad, and `tag` is the maximum overhead.
fn variable_ct(id: &str) -> bool {
    id.starts_with("elmd")
        || [
            "artemia128v1",
            "artemia128v12",
            "colm127v1",
            "flexaead128b064v1",
            "juliusv1draft",
            "colm0v1",
            "julius",
            "proest128copav1",
            // APE pads every message to whole 16-byte blocks (glue ct_len): 5 bytes -> 16 + 16-byte tag
            "proest128apev1",
            "proest256apev1",
            "shellaes128v2d5n64",
            // probe stage_1204: overhead varies with the message length (padding)
            "aescopav2",
            "artemia256v1",
            "artemia256v12",
            "clae128v1",
            "flexaead128b064v12",
            "flexaead128b128v1",
            "flexaead128b128v12",
            "flexaead256b128v12",
            "flexaead256b256v1",
            "flexaead256b256v12",
            "minalpher",
            "minalpherv11",
            "proest128otrv1",
            "proest256copav1",
            "proest256otrv1",
            "qameleon128128128tcgpv1",
            "qameleon12812864gpv1",
            "qameleon12812896gpv1",
            "shellaes128v2d4n64",
            "shellaes128v2d4n80",
            "shellaes128v2d5n80",
            "shellaes128v2d6n64",
            "shellaes128v2d6n80",
            "shellaes128v2d7n64",
            "shellaes128v2d7n80",
            "shellaes128v2d8n64",
            "shellaes128v2d8n80",
            "primatesv1ape120",
            // LAEM: ciphertext up to 2 * message + 16 (glue)
            "laemsimon128v1",
            "laemsimon192v1",
            "laemsimon256v1",
        ]
        .contains(&id)
}

const NO_AAD: &[&str] = &[
    "helix",
    "tkip",
    "box-curve25519xsalsa20poly1305",
    // the packet length (first 4 plaintext bytes) is the authenticated header; no separate aad
    "chacha20-poly1305-openssh",
    "vmpc-mac",
    "ocb1",
    "ocb2-aes128",
    "xsalsa20poly1305",
];

/// Public-key encryption that is IND-CPA only (the upstream names itself so, e.g. `CRYPTO_ALGNAME
/// "KINDI_CPA"`): no ciphertext integrity, so a modified ciphertext may decrypt to the original.
const CPA_PKE: &[&str] = &[
    "kindi-256-3-4-2-pke-r1",
    "kindi-256-5-2-2-pke-r1",
    "kindi-512-2-2-2-pke-r1",
    "kindi-512-2-4-1-pke-r1",
    "kindi-512-3-2-1-pke-r1",
    // no redundancy at all: deterministic (Naccache-Stern) or explicitly CPA schemes
    "naccache-stern",
    "cramer-shoup-lite",
    "blum-goldwasser",
    "ibe-cocks-id",
];

/// KEMs that are IND-CPA only (no re-encryption check in `crypto_kem_dec`): their decoding absorbs
/// small ciphertext changes, so a modified ciphertext may decapsulate to the original secret.
/// ThreeBears `cpa`/`cpax` and `ephem` (params.h `CCA 0`); KCL OKCN/AKCN and CFPKM (kem.c decodes only).
fn cpa_kem(id: &str) -> bool {
    (id.starts_with("threebears")
        && (id.ends_with("cpa") || id.ends_with("cpax") || id.contains("ephem")))
        || [
            "okcn-sec",
            "frodo-ccs16",
            "okcn-mlwe",
            "kcl-akcn-sec",
            "kcl-akcn-mlwe",
            // CFPKM: rounding-based KEM, crypto_kem_dec only decodes (no re-encryption)
            "cfpkm128-r1",
            // BCNS (Peikert reconciliation) is an unauthenticated exchange: rounding absorbs small changes
            "bcns15",
            "cfpkm182-r1",
            // Ouroboros-R: crypto_kem_dec recovers the error support and hashes it (no re-encryption);
            // the rank decoder can absorb a flipped bit (CI run 47733652654: same secret came out)
            "ouroboros-r-128-r1",
            "ouroboros-r-192-r1",
            "ouroboros-r-256-r1",
            // ROLLO-III is the same construction (its kem.cpp is Ouroboros-R's decapsulation: rank
            // support recovery, then a hash, no re-encryption; CI run 47945595622: same secret came out)
            "rollo-iii-128",
            "rollo-iii-192",
            "rollo-iii-256",
            // Ding key exchange: reconciliation (signal) decapsulation only, no re-encryption
            "ding-key-exchange-r1",
        ]
        .contains(&id)
}

/// Memory-encryption AEADs (QAMELEON ME): no associated data, whole memory lines only (line length in
/// bytes), and the 6464 variants take one nibble (0..=15) per byte, as their C code does.
const MEMORY_LINE: &[(&str, usize, bool)] = &[
    ("ciminion", 32, false),
    ("qameleon1286464mev1", 64, false),
    ("qameleon6464nnmev1", 128, true),
    ("qameleon6464tcmev1", 128, true),
];

/// Round trip of one memory line; a partial line, associated data and (nibble variants) a byte
/// above 15 must be refused.
fn memory_line(a: &AlgoInfo, c: &dyn nextssl_core::Aead, line: usize, nibbles: bool) {
    let (s, ctx) = (a.sizes, a.id);
    let n = fixed(s.key);
    let key = SymmetricKey::from_bytes(&vec![9u8; n], nextssl_core::Len::fixed(n)).unwrap();
    let nonce = vec![2u8; fixed(s.nonce)];
    let mask = if nibbles { 15 } else { 255 };
    let pt: Vec<u8> = (0..line).map(|i| (i * 7) as u8 & mask).collect();
    let ct = c.seal(&key, &nonce, b"", &pt).unwrap();
    assert_eq!(ct.len(), line + fixed(s.tag), "{ctx}");
    assert_eq!(
        &c.open(&key, &nonce, b"", &ct).unwrap()[..],
        &pt[..],
        "{ctx}"
    );
    assert_eq!(
        c.open(&key, &nonce, b"", &flip(ct.clone())).unwrap_err(),
        Error::AuthenticationFailed,
        "{ctx}"
    );
    assert!(c.seal(&key, &nonce, b"aad", &pt).is_err(), "{ctx}: aad");
    assert!(
        c.seal(&key, &nonce, b"", &pt[1..]).is_err(),
        "{ctx}: partial line"
    );
    if nibbles {
        let mut big = pt.clone();
        big[0] = 16;
        assert!(
            c.seal(&key, &nonce, b"", &big).is_err(),
            "{ctx}: nibble range"
        );
    }
}

/// Round trip of a construction without associated data: a non-empty `aad` must be refused.
fn no_aad(a: &AlgoInfo, c: &dyn nextssl_core::Aead) {
    let (s, ctx) = (a.sizes, a.id);
    let n = pick(s.key, 32);
    let key = SymmetricKey::from_bytes(&vec![9u8; n], nextssl_core::Len::fixed(n)).unwrap();
    let nonce = vec![2u8; pick(s.nonce, 12)];
    let ct = c.seal(&key, &nonce, b"", b"hello").unwrap();
    assert_eq!(ct.len(), 5 + fixed(s.tag), "{ctx}");
    assert_eq!(&c.open(&key, &nonce, b"", &ct).unwrap()[..], b"hello");
    assert_eq!(
        c.open(&key, &nonce, b"", &flip(ct.clone())).unwrap_err(),
        Error::AuthenticationFailed
    );
    assert!(c.seal(&key, &nonce, b"aad", b"x").is_err(), "{ctx}: aad");
}

/// PAKEs with a password format, a key per side or a fixed context: these come from the first vector.
const PAKE_FROM_KAT: &[&str] = &["pake-j-pake-p256", "pake-pace-ecdh-cam", "pake-sae-pk"];

/// Key exchanges whose two sides differ (parameter `role`).
const ROLE_KEX: &[&str] = &[
    "crypto-kx",
    "fhmqv-p256-sha256",
    "hmqv-p256-sha256",
    "kex-double-ratchet",
    "kex-noise-ik",
    "kex-noise-ik-psk",
    "kex-noise-kk",
    "kex-noise-nk",
    "kex-noise-nn",
    "kex-noise-xk",
    "kex-noise-xx",
    "kex-ntor",
    "kex-ntorv3",
    "kex-pqxdh",
    "kex-ssh-curve25519",
    "kex-ssh-curve448",
    "kex-ssh-gss",
    "kex-unified-model",
    "kex-x3dh",
    "sm9-kex",
];

/// The parameters one side of a two-party protocol has in the first vector: the object `side` when there is one
/// (byte strings are hex, with or without the suffix `_hex`), else the required parameters from the vector itself.
fn side_params(a: &AlgoInfo, side: &str) -> (Params, J) {
    let path = algos_dir().join(a.dir).join(a.kat[0]);
    let doc: J = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let v = doc["vectors"][0].clone();
    let mut p = a.smoke_params();
    if let Some(o) = v.get(side).and_then(J::as_object) {
        for (k, x) in o {
            let name = k.strip_suffix("_hex").unwrap_or(k);
            p = match x {
                J::Number(n) => p.with(name, Value::U32(n.as_u64().unwrap() as u32)),
                _ if k == "role" => p,
                _ => p.with(name, Value::Bytes(unhex(x.as_str().unwrap()))),
            };
        }
    } else {
        for spec in a.params.iter().filter(|p| p.required) {
            let name = spec.name;
            if let Some(x) = v.get(format!("{name}_hex")).and_then(J::as_str) {
                p = p.with(name, Value::Bytes(unhex(x)));
            }
        }
    }
    (p, v)
}

/// `crypto-kx`: the two sides are two instances (parameter `role`) and must agree.
fn kx_roles(a: &AlgoInfo) {
    let side = |role: &str| {
        let from = if role == "client" {
            "params_a"
        } else {
            "params_b"
        };
        let p = side_params(a, from).0;
        let p = p.with("role", Value::Str(role.to_string()));
        match instantiate_in(all(), Policy::Any, a.id, &p).unwrap() {
            Instance::Kex(k) => k,
            _ => panic!("{}: not a key exchange", a.id),
        }
    };
    let (c, s) = (side("client"), side("server"));
    let (pa, sa) = c.keypair(&mut rng()).unwrap();
    let (pb, sb) = s.keypair(&mut rng()).unwrap();
    assert_eq!(
        c.agree(&sa, &pb).unwrap(),
        s.agree(&sb, &pa).unwrap(),
        "{}",
        a.id
    );
}

/// Generic behaviour per kind using only metadata sizes. Returns the kind for coverage.
/// Algorithms whose inputs have a fixed form (a sector number as nonce, an HOTP counter, odd-parity keys,
/// field elements, ...): the generic smoke inputs are refused, so the smoke run takes them from their own vectors.
const FROM_KAT: &[&str] = &[
    "adiantum-cipher",
    "bear-lion",
    "bitlocker-aes-cbc-elephant",
    "blum-blum-shub",
    "cryptopro-key-wrap",
    "eax-prime",
    "evp-bytestokey",
    "ewcdm",
    "fe1-fpe",
    "ff3-1",
    "ffx-a10",
    "ffx-a2",
    "fish",
    "hotp",
    "kexp15",
    "kexp15-magma",
    "krb5-aes-cts-hmac-sha1-96",
    "krb5-aes-cts-hmac-sha2",
    "krb5-aes256-cts-hmac-sha384-192",
    "krb5-camellia-cts-cmac",
    "krb5-rc4-hmac",
    "ocra",
    "mmh",
    "pasta",
    "pmac-plus",
    "rasta",
    "rescue-prime",
    "square-hash",
    "swifft",
    "tip5",
    "rc2-key-wrap",
    "tdes-key-wrap",
    "totp",
    "wep",
    "dst40",
    "dst80",
    "iacbc",
    "iapm",
    "maa",
    "monolith",
    "reinforced-concrete",
];

/// Smoke run on the inputs of the first vector: the operation, its inverse, a changed input, a wrong key length.
fn smoke_from_kat(a: &AlgoInfo) {
    let ctx = a.id;
    let path = algos_dir().join(a.dir).join(a.kat[0]);
    let doc: J = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let v = &doc["vectors"][0];
    let hex = |n: &str| {
        unhex(
            v[n].as_str()
                .unwrap_or_else(|| panic!("{ctx}: vector without {n}")),
        )
    };
    let key_of =
        |b: &[u8]| SymmetricKey::from_bytes(b, nextssl_core::Len::range(b.len(), b.len())).unwrap();
    let params = if v.get("params").is_some() {
        typed_params(a, params_of(v))
    } else {
        a.smoke_params()
    };
    let longer = |b: &[u8]| [b, &vec![1u8; 5000]].concat();
    match instantiate_in(all(), Policy::Any, a.id, &params).unwrap() {
        Instance::Hash(h) => {
            let (msg, want) = (hex("msg_hex"), hex("out_hex"));
            let mut out = vec![0u8; h.output_len()];
            h.digest(&msg, &mut out).unwrap();
            assert_eq!(out, want, "{ctx}");
            if !msg.is_empty() {
                assert!(
                    h.digest(&msg[1..], &mut out).is_err(),
                    "{ctx}: message length"
                );
            }
            assert!(
                h.digest(&msg, &mut vec![0u8; want.len() + 1]).is_err(),
                "{ctx}: output length"
            );
        }
        Instance::Mac(m) => {
            let (k, msg, tag) = (hex("key_hex"), hex("msg_hex"), hex("tag_hex"));
            let key = key_of(&k);
            let mut out = vec![0u8; tag.len()];
            m.tag(&key, &msg, &mut out).unwrap();
            assert_eq!(out, tag, "{ctx}");
            assert!(m.verify(&key, &msg, &tag).unwrap(), "{ctx}");
            assert!(!m.verify(&key, &msg, &flip(tag)).unwrap_or(false), "{ctx}");
            let empty = key_of(&[]);
            assert!(m.tag(&empty, &msg, &mut out).is_err(), "{ctx}: empty key");
        }
        Instance::Kdf(k) => {
            let (ikm, want) = (key_of(&hex("key_hex")), hex("out_hex"));
            let mut out = vec![0u8; want.len()];
            k.derive(&ikm, &hex("salt_hex"), &hex("info_hex"), &mut out)
                .unwrap();
            assert_eq!(out, want, "{ctx}");
            assert!(
                k.derive(&ikm, &hex("salt_hex"), &hex("info_hex"), &mut [])
                    .is_err(),
                "{ctx}: empty out"
            );
        }
        Instance::Aead(c) => {
            let (k, n, ad, pt) = (
                hex("key_hex"),
                hex("nonce_hex"),
                hex("aad_hex"),
                hex("pt_hex"),
            );
            let key = key_of(&k);
            let ct = c.seal(&key, &n, &ad, &pt).unwrap();
            assert_eq!(ct, hex("ct_hex"), "{ctx}");
            assert_eq!(c.open(&key, &n, &ad, &ct).unwrap()[..], pt[..], "{ctx}");
            assert_eq!(
                c.open(&key, &n, &ad, &flip(ct.clone())).unwrap_err(),
                Error::AuthenticationFailed,
                "{ctx}"
            );
            assert!(
                c.seal(&key, &longer(&n), &ad, &pt).is_err()
                    || a.sizes.nonce.unwrap().contains(longer(&n).len()),
                "{ctx}: nonce length"
            );
            assert!(
                c.seal(&key_of(&k[1..]), &n, &ad, &pt).is_err()
                    || a.sizes.key.unwrap().contains(k.len() - 1),
                "{ctx}: key length"
            );
        }
        Instance::StreamCipher(c) => {
            let (k, n) = (hex("key_hex"), hex("nonce_hex"));
            let (key, orig) = (key_of(&k), hex("data_hex"));
            let mut d = orig.clone();
            c.apply_keystream(&key, &n, &mut d).unwrap();
            assert_eq!(d, hex("out_hex"), "{ctx}");
            c.apply_keystream(&key, &n, &mut d).unwrap();
            assert_eq!(d, orig, "{ctx}");
            assert!(
                c.apply_keystream(&key, &longer(&n), &mut d).is_err(),
                "{ctx}: nonce length"
            );
            assert_eq!(d, orig, "{ctx}: data untouched on error");
        }
        Instance::BlockMode(m) => {
            let (k, n, pt) = (hex("key_hex"), hex("nonce_hex"), hex("pt_hex"));
            let key = key_of(&k);
            let ct = m.encrypt(&key, &n, &pt).unwrap();
            assert_eq!(ct, hex("ct_hex"), "{ctx}");
            assert_eq!(m.decrypt(&key, &n, &ct).unwrap()[..], pt[..], "{ctx}");
            assert!(
                m.encrypt(&key, &longer(&n), &pt).is_err(),
                "{ctx}: nonce length"
            );
            assert!(
                m.encrypt(&key_of(&[4; 3]), &n, &pt).is_err() || a.sizes.key.unwrap().contains(3),
                "{ctx}: short key"
            );
        }
        Instance::Prng(g) => {
            let (seed, want) = (hex("seed_hex"), hex("out_hex"));
            let mut out = vec![0u8; want.len()];
            g.generate(&seed, &mut out).unwrap();
            assert_eq!(out, want, "{ctx}");
            assert!(g.generate(&seed, &mut []).is_err(), "{ctx}: empty output");
        }
        _ => panic!("{ctx}: this kind has no smoke run from vectors"),
    }
}

fn smoke(a: &AlgoInfo, inst: &Instance) {
    let s = a.sizes;
    let ctx = a.id;
    if FROM_KAT.contains(&a.id) {
        return smoke_from_kat(a);
    }
    if let Some(reason) = a.smoke_skip {
        // Declared in algo.toml (`smoke = "skip"`, zk / he / threshold only); named in the log.
        println!("SMOKE SKIP {}: {reason}", a.id);
        return;
    }
    match inst {
        Instance::Hash(h) => {
            let mut out = vec![0u8; h.output_len()];
            // hashes that define no padding declare a minimum data length (N-Hash: whole blocks)
            let msg = match h.digest(b"abc", &mut out) {
                Err(nextssl_core::Error::InvalidLength { min, .. }) if min > 3 => vec![b'a'; min],
                // whole 2-byte blocks, no padding is defined
                Err(_) if ctx == "hirose-hash" => b"abcd".to_vec(),
                r => {
                    r.unwrap();
                    b"abc".to_vec()
                }
            };
            h.digest(&msg, &mut out).unwrap();
            let mut again = vec![0u8; h.output_len()];
            h.digest(&msg, &mut again).unwrap();
            assert_eq!(out, again, "{ctx}");
            assert!(h.digest(&msg, &mut vec![0u8; h.output_len() + 1]).is_err());
        }
        Instance::Xof(x) => {
            let (mut a1, mut a2) = (vec![0u8; 16], vec![0u8; 32]);
            x.squeeze(b"abc", &mut a1).unwrap();
            x.squeeze(b"abc", &mut a2).unwrap();
            if ["blake2xs", "blake2xb"].contains(&a.id) {
                // BLAKE2X puts the requested output length in the parameter block (XOF digest
                // length), so a shorter output is a different value, not a prefix (BLAKE2X spec §2).
                let mut again = vec![0u8; 16];
                x.squeeze(b"abc", &mut again).unwrap();
                assert_eq!(a1, again, "{ctx}: deterministic");
                assert_ne!(a1[..], a2[..16], "{ctx}: length is part of the input");
            } else {
                assert_eq!(a1[..], a2[..16], "{ctx}: prefix property");
            }
            assert!(x.squeeze(b"abc", &mut []).is_err(), "{ctx}: empty out");
        }
        Instance::Mac(m) => {
            // Everything below comes from the sizes the instance declares: key length, tag
            // length and (for block-oriented MACs) the message length.
            let sz = m.sizes();
            let key_len = sz.key.map(|k| pick(Some(k), 32)).expect("mac declares key");
            let mut key_bytes = vec![3u8; key_len];
            if ctx == "iclass-cipher" {
                // the message only selects key bytes, so they must differ
                key_bytes = (1..=key_len as u8).collect();
            }
            if ctx == "grain-128a-mac" {
                // authentication needs an IV whose first bit is 1
                key_bytes[16] = 0x83;
            }
            if ctx == "poly1305-aes" {
                // r = key bytes 16..32 must be clamped (Poly1305: r[4], r[8], r[12] have their low 2 bits clear)
                for i in [20, 24, 28] {
                    key_bytes[i] = 0;
                }
            }
            let key =
                SymmetricKey::from_bytes(&key_bytes, nextssl_core::Len::range(key_len, key_len))
                    .unwrap();
            let mut msg: Vec<u8> = match sz.block {
                // whole blocks only: the algorithm refuses anything else (no padding)
                Some(b) => (0..2 * pick(Some(b), 16)).map(|i| i as u8).collect(),
                None => b"msg".to_vec(),
            };
            if matches!(ctx, "128-eia3" | "128-eia1" | "128-eia2") {
                // data = COUNT (4) || BEARER (1) || DIRECTION (1, must be 0 or 1) || message
                msg[5] = 1;
            }
            if ctx == "orthros" {
                // a PRF of exactly one 16-byte block
                msg = vec![0x5a; 16];
            }
            if matches!(ctx, "uia1" | "uia2") {
                // data = COUNT (4) || FRESH (4) || DIRECTION (1, must be 0 or 1) || message
                msg[8] = 1;
            }
            let t = sz.tag.unwrap().max();
            let mut tag = vec![0u8; t];
            m.tag(&key, &msg, &mut tag).unwrap();
            assert!(m.verify(&key, &msg, &tag).unwrap(), "{ctx}");
            assert!(
                !m.verify(&key, &flip(msg.clone()), &tag).unwrap_or(false),
                "{ctx}"
            );
            assert!(!m.verify(&key, &msg, &flip(tag)).unwrap_or(false), "{ctx}");
            if sz.key.unwrap().min() > 0 {
                let empty = SymmetricKey::from_bytes(&[], nextssl_core::Len::range(0, 0)).unwrap();
                assert!(
                    m.tag(&empty, &msg, &mut vec![0u8; t]).is_err(),
                    "{ctx}: empty key"
                );
            }
            let min = sz.key.unwrap().min();
            if min > 1 {
                let short = SymmetricKey::from_bytes(
                    &vec![3u8; min - 1],
                    nextssl_core::Len::range(min - 1, min - 1),
                )
                .unwrap();
                assert!(
                    m.tag(&short, &msg, &mut vec![0u8; t]).is_err(),
                    "{ctx}: key shorter than declared"
                );
            }
        }
        Instance::Kdf(k) => {
            // ikm, salt, info and output lengths all come from the instance's declared sizes.
            let sz = k.sizes();
            let ikm_len = pick(sz.key, 32);
            let ikm_bytes = if ctx == "ed25519-to-curve25519" {
                // `input = public` takes an Ed25519 public key, which must be a valid point (an
                // arbitrary string is refused); the base point (y = 4/5) also serves as a secret seed.
                let mut b = vec![0x66u8; 32];
                b[0] = 0x58;
                b
            } else {
                vec![9u8; ikm_len]
            };
            let ikm =
                SymmetricKey::from_bytes(&ikm_bytes, nextssl_core::Len::range(ikm_len, ikm_len))
                    .unwrap();
            // FIPS 186-2 writes whole 40-byte blocks only (w_0 || w_1 per step)
            let out_len = if ctx == "eap-fips186-2-prf" {
                80
            } else {
                pick(sz.out, 42)
            };
            let salt = vec![b's'; pick(sz.salt, 4)];
            let mut info = vec![b'i'; pick(sz.info, 4)];
            if ctx == "bake-kdf" {
                // info is a little-endian size_t counter (bee2 bakeKDF num): keep it below 2^32 for wasm32.
                info[4..].fill(0);
            }
            let (mut o1, mut o2) = (vec![0u8; out_len], vec![0u8; out_len]);
            k.derive(&ikm, &salt, &info, &mut o1).unwrap();
            k.derive(&ikm, &salt, &info, &mut o2).unwrap();
            assert_eq!(o1, o2, "{ctx}");
            #[allow(clippy::unnecessary_map_or)] // is_none_or needs Rust 1.82, MSRV is 1.81
            let takes_info = sz.info.map_or(true, |l| l.max() > 0);
            if takes_info {
                // bake-kdf reads info as a size_t counter: change its low byte so it still fits a 32-bit size_t.
                let other = if ctx == "bake-kdf" {
                    let mut v = info.clone();
                    v[0] ^= 1;
                    v
                } else {
                    flip(info.clone())
                };
                k.derive(&ikm, &salt, &other, &mut o2).unwrap();
                assert_ne!(o1, o2, "{ctx}: info must matter");
            } else {
                assert!(
                    k.derive(&ikm, &salt, b"x", &mut o2).is_err(),
                    "{ctx}: info is not accepted, must be an error and not ignored"
                );
            }
            if sz.salt.is_some_and(|l| l.max() == 0) {
                assert!(
                    k.derive(&ikm, b"x", &info, &mut o2).is_err(),
                    "{ctx}: salt is not accepted, must be an error and not ignored"
                );
            }
            let max = sz.out.unwrap().max();
            if max < 1 << 20 {
                let mut too_long = vec![0u8; max + 1];
                assert!(
                    k.derive(&ikm, &salt, &info, &mut too_long).is_err(),
                    "{ctx}: over-long out"
                );
            }
            if sz.out.unwrap().min() > 0 {
                assert!(
                    k.derive(&ikm, &salt, &info, &mut []).is_err(),
                    "{ctx}: empty out"
                );
            }
        }
        Instance::PwHash(_) => { /* memory-hard; covered by the algorithm crate tests */ }
        Instance::Aead(c) if NO_AAD.contains(&a.id) => no_aad(a, &**c),
        Instance::Aead(c) if a.id == "mcmambo" => {
            // whole 64-byte lines only, with associated data
            let key = SymmetricKey::from_bytes(&[1; 32], nextssl_core::Len::fixed(32)).unwrap();
            let ct = c.seal(&key, &[2; 64], b"aad", &[7; 64]).unwrap();
            assert_eq!(ct.len(), 192, "{ctx}");
            assert_eq!(&c.open(&key, &[2; 64], b"aad", &ct).unwrap()[..], [7; 64]);
            assert_eq!(
                c.open(&key, &[2; 64], b"aad", &flip(ct.clone()))
                    .unwrap_err(),
                Error::AuthenticationFailed
            );
            assert!(c.open(&key, &[2; 64], b"AAD", &ct).is_err(), "{ctx}: aad");
            assert!(c.seal(&key, &[2; 64], b"aad", b"hello").is_err(), "{ctx}");
        }
        Instance::Aead(c) if MEMORY_LINE.iter().any(|m| m.0 == a.id) => {
            let &(_, line, nibbles) = MEMORY_LINE.iter().find(|m| m.0 == a.id).unwrap();
            memory_line(a, &**c, line, nibbles)
        }
        Instance::Aead(c) => {
            let kl = pick(s.key, 32);
            let mut kb = vec![1u8; kl];
            if a.id.ends_with("avalanchev1") {
                // AVALANCHE keys end in a 16-byte prime (the RMAC modulus); with a composite such as
                // 0x0101..01 the MAC no longer depends on the associated data. Use 2^128 - 159 (prime).
                for b in &mut kb[kl - 16..] {
                    *b = 0xff;
                }
                kb[kl - 16] = 0x61;
            }
            if a.id.starts_with("drygascon") {
                // DryGASCON rejects keys whose last 16 bytes do not form four pairwise distinct 32-bit words
                // (the spec's key condition); a constant key never satisfies it.
                for (i, b) in kb.iter_mut().enumerate() {
                    *b = i as u8 + 1;
                }
            }
            let key = SymmetricKey::from_bytes(&kb, nextssl_core::Len::fixed(kl)).unwrap();
            let nonce = vec![2u8; pick(s.nonce, 12)];
            let ct = c.seal(&key, &nonce, b"aad", b"hello").unwrap();
            let body = if PADDED.contains(&a.id) { 16 } else { 5 };
            if variable_ct(a.id) {
                // padding ciphers: the overhead is at most `tag` bytes, the exact length depends on the message
                assert!(
                    (5..=5 + fixed(s.tag) + 32).contains(&ct.len()),
                    "{ctx}: ct len {}",
                    ct.len()
                );
            } else {
                assert_eq!(ct.len(), body + fixed(s.tag), "{ctx}");
            }
            if UPSTREAM_NO_DECRYPT.contains(&a.id) {
                assert!(
                    c.open(&key, &nonce, b"aad", &ct).is_err(),
                    "{ctx}: upstream open"
                );
                return;
            }
            assert_eq!(&c.open(&key, &nonce, b"aad", &ct).unwrap()[..], b"hello");
            assert_eq!(
                c.open(&key, &nonce, b"aad", &flip(ct.clone())).unwrap_err(),
                Error::AuthenticationFailed
            );
            assert!(
                c.open(&key, &nonce, b"AAD", &ct).is_err(),
                "{ctx}: aad bound"
            );
            // wrong nonce length: one byte longer than the declared maximum (a range such as OCB's
            // 1..=15 accepts "one byte shorter"), or one byte for algorithms that take no nonce
            let bad_nonce = match s.nonce {
                _ if nonce.is_empty() => Some(vec![0u8]),
                Some(l) if l.min() != l.max() && l.max() < 4096 => Some(vec![2u8; l.max() + 1]),
                Some(l) if l.min() != l.max() && l.min() > 0 => Some(vec![2u8; l.min() - 1]),
                // any length is accepted: there is no wrong one to try
                Some(l) if l.min() != l.max() => None,
                _ => Some(nonce[1..].to_vec()),
            };
            if let Some(bad_nonce) = bad_nonce {
                assert!(
                    c.seal(&key, &bad_nonce, b"", b"x").is_err(),
                    "{ctx}: bad nonce length"
                );
            }
            let short = SymmetricKey::from_bytes(&[1u8; 5], nextssl_core::Len::fixed(5)).unwrap();
            assert!(
                c.seal(&short, &nonce, b"", b"x").is_err(),
                "{ctx}: short key"
            );
        }
        Instance::AeadNsec(c) => {
            let key = SymmetricKey::from_bytes(
                &vec![1u8; fixed(s.key)],
                nextssl_core::Len::fixed(fixed(s.key)),
            )
            .unwrap();
            let nonce = vec![2u8; pick(s.nonce, 12)];
            let nsec = vec![3u8; c.nsec_len()];
            let ct = c.seal(&key, &nonce, &nsec, b"aad", b"hello").unwrap();
            // overhead: the tag, plus the encrypted secret message number when the construction carries it
            let lo = if variable_ct(a.id) {
                5
            } else {
                5 + fixed(s.tag)
            };
            assert!(
                (lo..=5 + fixed(s.tag) + 32 + c.nsec_len()).contains(&ct.len()),
                "{ctx}: ct len {}",
                ct.len()
            );
            let (pt, ns) = c.open(&key, &nonce, b"aad", &ct).unwrap();
            assert_eq!((&pt[..], &ns[..]), (&b"hello"[..], &nsec[..]), "{ctx}");
            assert_eq!(
                c.open(&key, &nonce, b"aad", &flip(ct.clone())).unwrap_err(),
                Error::AuthenticationFailed
            );
            assert!(
                c.open(&key, &nonce, b"AAD", &ct).is_err(),
                "{ctx}: aad bound"
            );
            let long = vec![3u8; c.nsec_len() + 1];
            assert!(
                c.seal(&key, &nonce, &long, b"", b"x").is_err(),
                "{ctx}: bad nsec length"
            );
        }
        Instance::BlockCipher(b) => {
            // variable-key ciphers (Blowfish, Twofish, CAST, RC2): use the largest declared key up to 32 bytes
            let kl = pick(s.key, 32);
            let key =
                SymmetricKey::from_bytes(&vec![4u8; kl], nextssl_core::Len::fixed(kl)).unwrap();
            // 0x05 for permutations over a prime field: every element stays below the modulus
            let fill = if FIELD_PERM.contains(&a.id) { 5 } else { 0xA5 };
            let mut blk = vec![fill; pick(s.block, 16)];
            let orig = blk.clone();
            b.encrypt_block(&key, &mut blk).unwrap();
            assert_ne!(blk, orig, "{ctx}");
            if ENCRYPT_ONLY.contains(&a.id) {
                let r = b.decrypt_block(&key, &mut blk);
                assert!(matches!(r, Err(nextssl_core::Error::Unsupported)), "{ctx}");
            } else {
                b.decrypt_block(&key, &mut blk).unwrap();
                assert_eq!(blk, orig, "{ctx}");
            }
            assert!(
                b.encrypt_block(&key, &mut blk[1..]).is_err(),
                "{ctx}: bad block len"
            );
        }
        Instance::StreamCipher(c) => {
            // SRTP AES-CM takes 30 or 46 bytes (AES-128/256 key || 14-byte salt): 32 lies between them
            let kl = if a.id == "srtp-aes-cm" {
                30
            } else {
                pick(s.key, 32)
            };
            // the keys of the shift register generators hold polynomials, which need the constant term 1
            let lfsr = a.dir.contains("lfsr-generators");
            let kb = vec![if lfsr { 7u8 } else { 6 }; kl];
            let key = SymmetricKey::from_bytes(&kb, nextssl_core::Len::fixed(kl)).unwrap();
            // All-zero nonce: valid for every stream cipher, also those whose nonce carries a
            // bounded field (A5/x GSM frame number < 26*51*2048, GEA direction bit 0/1).
            let nonce = vec![0u8; s.nonce.unwrap().min()];
            let mut data = b"stream cipher round trip".to_vec();
            let orig = data.clone();
            c.apply_keystream(&key, &nonce, &mut data).unwrap();
            assert_ne!(data, orig, "{ctx}");
            c.apply_keystream(&key, &nonce, &mut data).unwrap();
            assert_eq!(data, orig, "{ctx}");
            let mut d = orig.clone();
            // wrong nonce length: one byte shorter, or one byte for ciphers that take no nonce
            let bad_nonce = if nonce.is_empty() {
                vec![0u8]
            } else {
                nonce[1..].to_vec()
            };
            assert!(
                c.apply_keystream(&key, &bad_nonce, &mut d).is_err(),
                "{ctx}: nonce len"
            );
            assert_eq!(d, orig, "{ctx}: data untouched on error");
        }
        Instance::BlockMode(m) => {
            // Data values stay below 10 so format-preserving modes (radix 10) accept them; the
            // length is two cipher blocks, valid for block modes without padding, XTS and key wrap.
            let sz = m.sizes();
            let kl = pick(sz.key, 32);
            // distinct key bytes: XTS refuses equal key halves
            let kb: Vec<u8> = (0..kl)
                .map(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
                .collect();
            let key = SymmetricKey::from_bytes(&kb, nextssl_core::Len::fixed(kl)).unwrap();
            let nl = sz.nonce.unwrap().min();
            let nonce = vec![5u8; nl];
            // TET takes any number of bytes, but at least 16
            let n = if a.id == "tet" { 32 } else { 0 }
                + if ONE_BLOCK.contains(&a.id) { 1 } else { 2 } * fixed(sz.block);
            let pt: Vec<u8> = (0..n).map(|i| ((i * 7) % 10) as u8).collect();
            let ct = m.encrypt(&key, &nonce, &pt).unwrap();
            assert_ne!(ct, pt, "{ctx}");
            assert_eq!(&m.decrypt(&key, &nonce, &ct).unwrap()[..], &pt[..], "{ctx}");
            // one byte below the smallest declared key length (a range such as Mercy's 1..=256 accepts kl - 1)
            let sl = sz.key.unwrap().min().max(1) - 1;
            let short =
                SymmetricKey::from_bytes(&vec![4u8; sl], nextssl_core::Len::fixed(sl)).unwrap();
            assert!(m.encrypt(&short, &nonce, &pt).is_err(), "{ctx}: short key");
            assert!(
                m.encrypt(&key, &vec![5u8; sz.nonce.unwrap().max() + 1], &pt)
                    .is_err(),
                "{ctx}: long nonce/iv"
            );
        }
        Instance::Kem(k) => {
            let (pk, sk) = k.keygen(&mut rng()).unwrap();
            assert!(s.pk.unwrap().contains(pk.len()), "{ctx}: pk size");
            assert!(s.sk.unwrap().contains(sk.len()), "{ctx}: sk size");
            let (ct, ss) = k.encaps(&pk, &mut rng_at(ENCAPS_STREAM)).unwrap();
            assert_eq!(ct.len(), fixed(s.ct), "{ctx}");
            assert_eq!(ss.len(), fixed(s.ss), "{ctx}");
            assert_eq!(k.decaps(&sk, &ct).unwrap(), ss, "{ctx}");
            // a flipped ciphertext is rejected: either implicitly (a different secret comes out) or
            // explicitly (an error); it must never decapsulate to the original secret
            let bad =
                Ciphertext::from_vec(flip(ct.into_vec()), nextssl_core::Len::fixed(fixed(s.ct)))
                    .unwrap();
            if let Ok(other) = k.decaps(&sk, &bad) {
                if !cpa_kem(a.id) {
                    assert_ne!(other, ss, "{ctx}");
                }
            }
            // A rejection the upstream reports only through its return code must not come out as a secret an attacker
            // knows: all zero (the untouched buffer) or the same for every bad ciphertext.
            let (good, _) = k.encaps(&pk, &mut rng_at(ENCAPS_STREAM)).unwrap();
            let mut secrets = Vec::new();
            for at in [0, good.len() / 2, good.len() - 1] {
                let mut b = good.as_bytes().to_vec();
                b[at] ^= 1;
                let b = Ciphertext::from_vec(b, nextssl_core::Len::fixed(fixed(s.ct))).unwrap();
                if let Ok(other) = k.decaps(&sk, &b) {
                    assert!(
                        other.as_bytes().iter().any(|x| *x != 0),
                        "{ctx}: a bad ciphertext (byte {at}) gives the all-zero secret"
                    );
                    if other != ss {
                        assert!(
                            !secrets.contains(&other),
                            "{ctx}: bad ciphertexts give one fixed secret"
                        );
                        secrets.push(other);
                    }
                }
            }
            let short = Ciphertext::from_vec(vec![0; 3], nextssl_core::Len::fixed(3)).unwrap();
            assert!(k.decaps(&sk, &short).is_err(), "{ctx}: short ct");
        }
        Instance::Kex(_) if ROLE_KEX.contains(&a.id) => kx_roles(a),
        Instance::Kex(k) => {
            let (pa, sa) = k.keypair(&mut rng()).unwrap();
            let (pb, sb) = if s.seed.is_some_and(|l| l.max() == 0) {
                // `seed = 0`: the upstream has no deterministic key generation, which must be an
                // explicit `Unsupported`, never a key from some other source.
                let seed = Seed::from_bytes(&[0x33u8; 32], nextssl_core::Len::fixed(32)).unwrap();
                assert!(
                    matches!(
                        k.keypair_from_seed(&seed),
                        Err(nextssl_core::Error::Unsupported)
                    ),
                    "{ctx}: seed = 0 but keypair_from_seed did not answer Unsupported"
                );
                k.keypair(&mut rng()).unwrap()
            } else {
                // key exchanges with long secret exponents take a longer seed
                let n = pick(s.seed, 32);
                // first byte 0: a seed that is the private scalar must stay below the group order, whose
                // top byte is 0x01 when the order is one bit longer than a whole byte (secp224k1, P-521)
                let mut sb = vec![0x33u8; n];
                sb[0] = 0;
                let seed = Seed::from_bytes(&sb, nextssl_core::Len::fixed(n)).unwrap();
                k.keypair_from_seed(&seed).unwrap()
            };
            assert!(s.pk.unwrap().contains(pa.len()), "{ctx}: pk size");
            assert_eq!(
                k.agree_with_rng(&sa, &pb, &mut rng()).unwrap(),
                k.agree_with_rng(&sb, &pa, &mut rng()).unwrap(),
                "{ctx}"
            );
            let zero =
                PublicKey::from_vec(vec![0; fixed(s.pk)], nextssl_core::Len::fixed(fixed(s.pk)))
                    .unwrap();
            assert!(
                k.agree_with_rng(&sa, &zero, &mut rng()).is_err(),
                "{ctx}: low-order point"
            );
        }
        Instance::Sign(g) => {
            let (pk, sk) = g.keygen(&mut rng()).unwrap();
            assert!(s.pk.unwrap().contains(pk.len()), "{ctx}: pk size");
            // A scheme that signs a fixed-size vector (no hash in front, e.g. HiMQ) declares its message
            // length as `block`; every other signer takes any message.
            let msg: Vec<u8> = match s.block {
                Some(b) => (0..b.max()).map(|i| i as u8).collect(),
                None => b"message".to_vec(),
            };
            let sig = g.sign(&sk, &msg, b"", &mut rng_at(ENCAPS_STREAM)).unwrap();
            if UPSTREAM_NO_VERIFY.contains(&a.id) {
                assert!(
                    !g.verify(&pk, &msg, b"", &sig).unwrap_or(false),
                    "{ctx}: upstream verify"
                );
                return;
            }
            assert!(g.verify(&pk, &msg, b"", &sig).unwrap(), "{ctx}");
            assert!(
                TRUNC_HASH.contains(&a.id)
                    || !g
                        .verify(&pk, &flip(msg.clone()), b"", &sig)
                        .unwrap_or(false),
                "{ctx}"
            );
            let bad = Signature::from_vec(
                flip(sig.clone().into_vec()),
                nextssl_core::Len::fixed(sig.len()),
            )
            .unwrap();
            if !FLOAT_SIG.contains(&a.id) {
                assert!(!g.verify(&pk, &msg, b"", &bad).unwrap_or(false), "{ctx}");
            }
            if s.ctx.map(|c| c.max()) == Some(0) {
                assert!(
                    g.sign(&sk, b"m", b"ctx", &mut rng()).is_err(),
                    "{ctx}: ctx must not be ignored"
                );
            }
            let wrong: PrivateKey =
                PrivateKey::from_vec(vec![1; 3], nextssl_core::Len::fixed(3)).unwrap();
            assert!(
                g.sign(&wrong, b"m", b"", &mut rng()).is_err(),
                "{ctx}: bad sk length"
            );
        }
        Instance::Rng(_) | Instance::Drbg(_) | Instance::Encoding(_) => {}
        Instance::Mode(_) | Instance::Checksum(_) | Instance::Pow(_) => {}
        Instance::Prng(g) => {
            let sz = g.sizes();
            let seed = vec![0x5Au8; pick(sz.seed, 16)];
            let n = pick(sz.out, 40);
            let (mut a, mut b) = (vec![0u8; n], vec![0u8; n]);
            g.generate(&seed, &mut a).unwrap();
            g.generate(&seed, &mut b).unwrap();
            assert_eq!(a, b, "{ctx}: not deterministic");
            if n > 1 {
                let mut short = vec![0u8; n - 1];
                g.generate(&seed, &mut short).unwrap();
                assert_eq!(short, a[..n - 1], "{ctx}: shorter request is not a prefix");
            }
            let mut other_seed = seed.clone();
            // a high bit of the last byte: generators that force low bits (PCG MCG) still see it
            let last = other_seed.len() - 1;
            other_seed[last] ^= 0x80;
            let mut c = vec![0u8; n];
            g.generate(&other_seed, &mut c).unwrap();
            assert_ne!(a, c, "{ctx}: seed ignored");
            assert!(g.generate(&seed, &mut []).is_err(), "{ctx}: empty output");
            if let Some(m) = sz.seed {
                if m.max() < 4096 {
                    assert!(
                        g.generate(&vec![1u8; m.max() + 1], &mut a).is_err(),
                        "{ctx}: long seed"
                    );
                }
                if m.min() > 0 {
                    assert!(
                        g.generate(&vec![1u8; m.min() - 1], &mut a).is_err(),
                        "{ctx}: short seed"
                    );
                }
            }
        }
        Instance::HashToCurve(h) => {
            let a = h.hash(b"msg", b"dst").unwrap();
            assert_eq!(a, h.hash(b"msg", b"dst").unwrap(), "{ctx}: deterministic");
            assert_ne!(a, h.encode(b"msg", b"dst").unwrap(), "{ctx}: ro vs nu");
            assert!(h.hash(b"msg", b"").is_err(), "{ctx}: empty dst");
            assert!(h.hash(b"msg", &[1u8; 256]).is_err(), "{ctx}: long dst");
        }
        Instance::Oprf(o) => {
            let (pk, sk) = o.keygen(&mut rng()).unwrap();
            let (st, bl) = o.blind(b"input", &mut rng()).unwrap();
            let (ev, pr) = o.evaluate(&sk, &bl, &[], &mut rng()).unwrap();
            let a = o.finalize(&st, b"input", &ev, &pr, &pk, &[]).unwrap();
            let (st2, bl2) = o.blind(b"input", &mut rng()).unwrap();
            let (ev2, pr2) = o.evaluate(&sk, &bl2, &[], &mut rng()).unwrap();
            let b = o.finalize(&st2, b"input", &ev2, &pr2, &pk, &[]).unwrap();
            assert_eq!(*a, *b, "{ctx}: blinding changed the output");
            assert!(o.blind(b"", &mut rng()).is_err(), "{ctx}: empty input");
        }
        Instance::Pke(p) => {
            let (pk, sk) = p.keygen(&mut rng()).unwrap();
            assert!(s.pk.unwrap().contains(pk.len()), "{ctx}: pk length");
            assert!(s.sk.unwrap().contains(sk.len()), "{ctx}: sk length");
            let pt = vec![0x42u8; pick(s.out, 16)];
            // the attributes of this scheme are numbers
            let numbers = a.id == "abe-lewko-waters-decentralized";
            let label =
                vec![if numbers { b'3' } else { 0x4C }; if numbers { 1 } else { pick(s.ctx, 5) }];
            if DATASET_OPTIONAL.contains(&a.id) {
                assert!(
                    p.encrypt(&pk, &pt, &label, &mut rng()).is_err(),
                    "{ctx}: no dataset"
                );
                return;
            }
            let ct = p.encrypt(&pk, &pt, &label, &mut rng()).unwrap();
            assert!(s.ct.unwrap().contains(ct.len()), "{ctx}: ct length");
            // the label of encryption is the list of revoked users, the one of decryption the user
            let revocation = a.id == "abe-rabe-sahai-waters-ibe-revocation";
            let encrypted_for = label.clone();
            let label = if revocation {
                assert!(p.decrypt(&sk, &ct, &label).is_err(), "{ctx}: revoked user");
                b"UUUUU".to_vec()
            } else {
                label
            };
            assert_eq!(&p.decrypt(&sk, &ct, &label).unwrap()[..], &pt[..], "{ctx}");
            // every failure is the one uniform error; the only alternative is implicit rejection
            // (RSA PKCS#1 v1.5): a synthetic plaintext that is never the original. IND-CPA-only
            // schemes have no ciphertext integrity and their decryption rounds noise away, so a
            // one-bit change may decrypt to the original: they must only not fail in another way.
            if CPA_PKE.contains(&ctx) {
                if let Err(e) = p.decrypt(&sk, &flip(ct.clone()), &label) {
                    assert_eq!(e, Error::AuthenticationFailed, "{ctx}: flipped ct");
                }
            } else {
                match p.decrypt(&sk, &flip(ct.clone()), &label) {
                    Err(e) => assert_eq!(e, Error::AuthenticationFailed, "{ctx}: flipped ct"),
                    Ok(got) => assert_ne!(
                        &got[..],
                        &pt[..],
                        "{ctx}: flipped ct decrypted to the original"
                    ),
                }
            }
            if s.ctx.map(|c| c.max()).unwrap_or(0) > 0 {
                let other = if revocation {
                    encrypted_for
                } else {
                    vec![if numbers { b'4' } else { 0x4D }; label.len().max(1)]
                };
                assert_eq!(
                    p.decrypt(&sk, &ct, &other).err(),
                    Some(Error::AuthenticationFailed),
                    "{ctx}: wrong label"
                );
            } else {
                assert!(
                    p.encrypt(&pk, &pt, b"label", &mut rng()).is_err(),
                    "{ctx}: label must not be ignored"
                );
            }
            assert!(
                p.decrypt(&sk, &[0u8; 3], &label).is_err(),
                "{ctx}: short ct"
            );
            let max_pt = s.out.unwrap().max();
            if max_pt < (1 << 20) {
                assert!(
                    p.encrypt(&pk, &vec![1u8; max_pt + 1], &label, &mut rng())
                        .is_err(),
                    "{ctx}: over-long plaintext"
                );
            }
        }
        Instance::Pake(k) => {
            let mut pw = vec![0x70u8; pick(s.key, 13)];
            let mut context = b"ctx".to_vec();
            let (mut ka, mut kb) = (None, None);
            if PAKE_FROM_KAT.contains(&a.id) {
                let mut side = |n: &str| {
                    let (p, v) = side_params(a, n);
                    pw = unhex(v["password_hex"].as_str().unwrap());
                    context = unhex(v["context_hex"].as_str().unwrap());
                    match instantiate_in(all(), Policy::Any, a.id, &p).unwrap() {
                        Instance::Pake(k) => Some(k),
                        _ => unreachable!(),
                    }
                };
                (ka, kb) = (side("params_a"), side("params_b"));
            }
            let (ka, kb) = (ka.as_ref().unwrap_or(k), kb.as_ref().unwrap_or(k));
            let (da, db) = run_pake(&**ka, &**kb, &context, &pw, &pw);
            let (da, db) = (
                da.expect("initiator finished"),
                db.expect("responder finished"),
            );
            assert_eq!(da, db, "{ctx}: same password, same secret");
            assert!(s.ss.unwrap().contains(da.len()), "{ctx}: secret length");
            // a different password never yields equal secrets
            let mut other = pw.clone();
            other[0] ^= 1;
            let (xa, xb) = run_pake(&**ka, &**kb, &context, &pw, &other);
            if let (Some(xa), Some(xb)) = (xa, xb) {
                assert_ne!(xa, xb, "{ctx}: wrong password agreed");
            }
            // a junk first message ends the exchange
            let (st, _) = kb
                .start(PakeRole::Responder, &pw, &context, &mut rng())
                .unwrap();
            // (SRP accepts any non-zero A and only fails at the proof, so "continues" is allowed;
            // finishing with a secret on junk is not)
            assert!(
                !matches!(st.step(&[0xFFu8; 7]), Ok(PakeStep::Done(..))),
                "{ctx}: junk message finished the exchange"
            );
            assert!(
                ka.start(PakeRole::Initiator, &[], &context, &mut rng())
                    .is_err()
                    || s.key.unwrap().min() == 0,
                "{ctx}: empty password"
            );
        }
        Instance::StatefulSign(g) => {
            let (pk, mut key): (PublicKey, StatefulKey) = g.keygen(&mut rng()).unwrap();
            assert!(s.pk.unwrap().contains(pk.len()), "{ctx}: pk size");
            let before = g.remaining(&key).unwrap();
            assert_eq!(before, g.max_signatures(), "{ctx}");
            // a failing persist releases nothing and leaves the key as it was
            let mut fail = |_: &[u8]| -> nextssl_core::Result<()> { Err(Error::PersistFailed) };
            assert!(g.sign(&mut key, b"m", &mut fail).is_err(), "{ctx}");
            assert_eq!(g.remaining(&key).unwrap(), before, "{ctx}: state moved");
            let mut stored: Vec<u8> = Vec::new();
            let mut keep = |b: &[u8]| -> nextssl_core::Result<()> {
                stored = b.to_vec();
                Ok(())
            };
            let sig = g.sign(&mut key, b"message", &mut keep).unwrap();
            assert_eq!(
                stored,
                key.as_bytes(),
                "{ctx}: persisted state is the new state"
            );
            assert_eq!(g.remaining(&key).unwrap(), before - 1, "{ctx}");
            assert!(s.sig.unwrap().contains(sig.len()), "{ctx}");
            assert!(g.verify(&pk, b"message", &sig).unwrap(), "{ctx}");
            assert!(!g.verify(&pk, b"messagE", &sig).unwrap_or(false), "{ctx}");
            // small keys are run to exhaustion: the next call is an explicit error, no persist
            if g.max_signatures() <= 64 {
                let mut never = |_: &[u8]| -> nextssl_core::Result<()> {
                    panic!("persist called for an exhausted key")
                };
                let mut noop = |_: &[u8]| -> nextssl_core::Result<()> { Ok(()) };
                while g.remaining(&key).unwrap() > 0 {
                    g.sign(&mut key, b"x", &mut noop).unwrap();
                }
                assert_eq!(
                    g.sign(&mut key, b"x", &mut never).err(),
                    Some(Error::KeyExhausted),
                    "{ctx}"
                );
            }
        }
        Instance::Zk(z) => {
            // The statement and witness encodings are relation-specific, so the generic run only
            // checks setup and that garbage is never accepted. Heavy systems declare smoke = skip.
            let setup = z.setup(&[], &mut rng()).unwrap();
            assert!(!z.verify(&setup, &[], &[0u8; 8]).unwrap_or(false), "{ctx}");
        }
        Instance::Threshold(t) => {
            // a scalar-sized secret (FROST) must be below the group order in either byte order
            let mut secret = match s.key {
                Some(k) => vec![0x05u8; k.min()],
                None => vec![0x5Au8; 32],
            };
            if secret.len() == 57 {
                secret[56] = 0;
            }
            let n = 3.min(t.max_parties());
            let th = 2.min(n);
            let shares = t.split(&secret, th, n, &mut rng()).unwrap();
            assert_eq!(shares.len(), n, "{ctx}");
            assert_eq!(&t.combine(&shares[..th]).unwrap()[..], &secret[..], "{ctx}");
            for (tt, nn) in [(0, n), (n + 1, n), (1, t.max_parties() + 1)] {
                assert!(
                    t.split(&secret, tt, nn, &mut rng()).is_err(),
                    "{ctx}: {tt}/{nn}"
                );
            }
            if th > 1 {
                // too few shares: an error, never the secret
                assert_ne!(
                    t.combine(&shares[..1]).ok().map(|v| v.to_vec()),
                    Some(secret.clone()),
                    "{ctx}: one share revealed the secret"
                );
            }
            let dup = [shares[0].as_bytes().to_vec(), shares[0].as_bytes().to_vec()];
            let dup: Vec<nextssl_core::Share> = dup
                .iter()
                .map(|b| {
                    nextssl_core::Share::from_bytes(b, nextssl_core::Len::range(0, 1 << 20))
                        .unwrap()
                })
                .collect();
            assert_ne!(
                t.combine(&dup).ok().map(|v| v.to_vec()),
                Some(secret.clone()),
                "{ctx}: duplicate shares reconstructed"
            );
        }
        Instance::Vdf(v) => {
            let least = if ctx == "vrf-pietrzak-vdf" { 150 } else { 8u64 };
            let t = least.min(v.max_t());
            // chiavdf counts the seed up to the next prime, so seeds a few steps apart share a discriminant
            // (see the test in that crate); there the other challenge has to differ in a high byte
            let other: &[u8] = if ctx == "vrf-verifiable-delay" {
                b"Challenge"
            } else {
                b"challengE"
            };
            let (out, proof) = v.eval(b"challenge", t).unwrap();
            assert!(v.verify(b"challenge", t, &out, &proof).unwrap(), "{ctx}");
            assert!(!v.verify(other, t, &out, &proof).unwrap_or(false), "{ctx}");
            assert!(
                !v.verify(b"challenge", t, &out, &flip(proof))
                    .unwrap_or(false),
                "{ctx}"
            );
            assert!(v.eval(b"challenge", 0).is_err(), "{ctx}: t = 0");
            if v.max_t() < u64::MAX {
                assert!(
                    v.eval(b"challenge", v.max_t() + 1).is_err(),
                    "{ctx}: t over cap"
                );
                assert!(
                    v.verify(b"challenge", v.max_t() + 1, &out, &[]).is_err(),
                    "{ctx}: verify t over cap"
                );
            }
        }
        Instance::He(h) => {
            let keys = h.keygen(&[], &mut rng()).unwrap();
            // convention: a one-byte unsigned integer plaintext
            let c2 = h.encrypt(&keys.public, &[2], &mut rng()).unwrap();
            let c3 = h.encrypt(&keys.public, &[3], &mut rng()).unwrap();
            assert_eq!(&h.decrypt(&keys.secret, &c2).unwrap()[..], &[2], "{ctx}");
            let all_ops = [
                HeOp::Add,
                HeOp::Sub,
                HeOp::Mul,
                HeOp::Neg,
                HeOp::And,
                HeOp::Or,
                HeOp::Xor,
                HeOp::Not,
            ];
            for op in all_ops {
                if !h.ops().contains(&op) {
                    assert_eq!(
                        h.eval(op, &[&c2, &c3], &keys.eval).err(),
                        Some(Error::Unsupported),
                        "{ctx}: undeclared op {op:?}"
                    );
                }
            }
            if h.ops().contains(&HeOp::Add) {
                let sum = h.eval(HeOp::Add, &[&c2, &c3], &keys.eval).unwrap();
                assert_eq!(&h.decrypt(&keys.secret, &sum).unwrap()[..], &[5], "{ctx}");
                assert!(
                    h.eval(HeOp::Add, &[&c2], &keys.eval).is_err(),
                    "{ctx}: operand count"
                );
            }
        }
    }
}

/// Runs a two-party exchange with an in-process message queue. Returns each side's secret when
/// it finished; a rejected message ends the run with whatever finished before.
fn run_pake(
    ka: &dyn nextssl_core::Pake,
    kb: &dyn nextssl_core::Pake,
    context: &[u8],
    pw_a: &[u8],
    pw_b: &[u8],
) -> (Option<SharedSecret>, Option<SharedSecret>) {
    use std::collections::VecDeque;
    let (sa, ma) = ka
        .start(PakeRole::Initiator, pw_a, context, &mut rng())
        .unwrap();
    // The responder has its own stream: with equal numbers on both sides PACE and Dragonfly see their own key
    // reflected and stop, as they must. A password that is not well-formed (SAE-PK) is refused here.
    let mut other = rng_at(0xA5A5);
    let Ok((sb, mb)) = kb.start(PakeRole::Responder, pw_b, context, &mut other) else {
        assert_ne!(pw_a, pw_b, "the password was refused");
        return (None, None);
    };
    let (mut sa, mut sb) = (Some(sa), Some(sb));
    let (mut qa, mut qb): (VecDeque<Vec<u8>>, VecDeque<Vec<u8>>) =
        (VecDeque::new(), VecDeque::new());
    if !ma.is_empty() {
        qb.push_back(ma);
    }
    if !mb.is_empty() {
        qa.push_back(mb);
    }
    let (mut da, mut db) = (None, None);
    for _ in 0..64 {
        let mut progressed = false;
        if let Some(m) = qb.pop_front() {
            progressed = true;
            if let Some(st) = sb.take() {
                match st.step(&m) {
                    Ok(PakeStep::Send(n, out)) => {
                        sb = Some(n);
                        if !out.is_empty() {
                            qa.push_back(out);
                        }
                    }
                    Ok(PakeStep::Done(ss, last)) => {
                        db = Some(ss);
                        qa.extend(last.filter(|l| !l.is_empty()));
                    }
                    Err(_) => return (da, db),
                }
            }
        }
        if let Some(m) = qa.pop_front() {
            progressed = true;
            if let Some(st) = sa.take() {
                match st.step(&m) {
                    Ok(PakeStep::Send(n, out)) => {
                        sa = Some(n);
                        if !out.is_empty() {
                            qb.push_back(out);
                        }
                    }
                    Ok(PakeStep::Done(ss, last)) => {
                        da = Some(ss);
                        qb.extend(last.filter(|l| !l.is_empty()));
                    }
                    Err(_) => return (da, db),
                }
            }
        }
        if (da.is_some() && db.is_some()) || !progressed {
            break;
        }
    }
    (da, db)
}

/// Stack for the per-algorithm worker. Classic McEliece keeps multi-hundred-KB arrays on the
/// stack (need roughly 1-2 MiB, mceliece6960119/8192128 the most); the registry shim does not
/// rely on this size, the test just uses a generous one.
#[cfg_attr(target_family = "wasm", allow(dead_code))]
const WORKER_STACK: usize = 64 << 20;
/// A real hang fails after this long instead of running forever. The reference implementations of
/// the slowest signatures (FAEST, Mirath, RYDE "s" sets) need several minutes per algorithm on a CI
/// runner shared by 4 workers (CI run 45416349331: 300 s reported them as hangs although they finish).
const PER_ALGO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(900);

/// SMOKE_JOBS=N runs N algorithms (or KAT files) at once; unset or 1 runs them one after another.
/// Two different algorithms never share C globals (every upstream symbol carries its own prefix).
/// WebAssembly has no threads, so there it is always 1.
fn jobs() -> usize {
    if cfg!(target_family = "wasm") {
        return 1;
    }
    std::env::var("SMOKE_JOBS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1)
}

/// Workers inside one smoke part: SMOKE_PART_JOBS, default 1. The 8 parts are separate tests, and
/// tools/testrun.py runs every test in its own process, 4 at a time on the 4-vCPU CI runners, so one
/// worker per part keeps 4 algorithms running at once, as the single smoke test did with SMOKE_JOBS=4.
/// SMOKE_JOBS per part gave 16 workers on 4 vCPUs and FAEST/Mirath passed the 900 s limit (CI run
/// 45790790602). Locally, run the parts side by side with `--test-threads N` instead.
fn part_jobs() -> usize {
    if cfg!(target_family = "wasm") {
        return 1;
    }
    std::env::var("SMOKE_PART_JOBS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1)
}

/// Runs `run` over `todo` with `jobs` threads; the results come back in `todo`'s order.
fn run_pool<I: Copy + Send + Sync, R: Send>(
    todo: &[I],
    jobs: usize,
    run: impl Fn(I) -> R + Sync,
) -> Vec<(I, R)> {
    if jobs == 1 {
        return todo.iter().map(|&a| (a, run(a))).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out = std::sync::Mutex::new(Vec::with_capacity(todo.len()));
    std::thread::scope(|s| {
        for _ in 0..jobs.min(todo.len()) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&a) = todo.get(i) else { break };
                let r = run(a);
                out.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push((i, a, r));
            });
        }
    });
    let mut v = out.into_inner().unwrap_or_else(|p| p.into_inner());
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|(_, a, r)| (a, r)).collect()
}

/// Waits for a worker's result up to PER_ALGO_TIMEOUT. Every minute it prints which algorithm is
/// still running, and a timeout is printed at once: if the whole test is killed from outside (the
/// runner's time limit), its output still names the algorithms that were slow or hung (CI run
/// 45393949691 lost that information).
fn wait_reporting<T>(rx: &std::sync::mpsc::Receiver<T>, label: &str) -> Option<T> {
    let step = std::time::Duration::from_secs(60);
    let start = std::time::Instant::now();
    loop {
        let left = PER_ALGO_TIMEOUT.saturating_sub(start.elapsed());
        if left.is_zero() {
            eprintln!("[hang] {label}: no result after {PER_ALGO_TIMEOUT:?}");
            return None;
        }
        match rx.recv_timeout(left.min(step)) {
            Ok(v) => return Some(v),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                eprintln!(
                    "[slow] {label}: still running after {} s",
                    start.elapsed().as_secs()
                );
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                eprintln!("[hang] {label}: worker ended without a result");
                return None;
            }
        }
    }
}

fn check_one(a: &'static AlgoInfo) {
    // Miri cannot execute foreign (C/C++) functions; `AlgoInfo::c_backed` is generated from
    // algo.toml `[upstream]`. Those are covered by the native, ASan/UBSan and wasm runs.
    #[cfg(miri)]
    if a.c_backed {
        return;
    }
    let inst = instantiate_in(all(), Policy::Any, a.id, &a.smoke_params())
        .unwrap_or_else(|e| panic!("{}: {e}", a.id));
    check_sizes(a, &inst).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(a.ctor.kind(), a.kind, "{}", a.id);
    #[cfg(miri)]
    if MIRI_SLOW.contains(&a.id) {
        return;
    }
    // Key generation and signing walk the whole tree (up to 2^25 leaves of 26+ hash chains): hours per
    // algorithm. These instantiate, check sizes and replay published vectors, but get no smoke run.
    if a.id.starts_with("lms-")
        && a.id.ends_with("-w8")
        && TALL_LMS.iter().any(|p| a.id.contains(p))
    {
        return;
    }
    if NO_KEYGEN.contains(&a.id) {
        return;
    }
    if (cfg!(windows) || cfg!(target_pointer_width = "32")) && LP64_ONLY.contains(&a.id) {
        println!(
            "smoke skipped (upstream needs a 64-bit unsigned long) {}",
            a.id
        );
        return;
    }
    if SMOKE_TOO_SLOW.contains(&a.id) {
        println!(
            "smoke skipped (key generation outlasts the CI limit) {}",
            a.id
        );
        return;
    }
    if DEEP.contains(&a.id) && std::env::var_os("NEXTSSL_DEEP").is_none() {
        println!("smoke left to the deep run (NEXTSSL_DEEP=1) {}", a.id);
        return;
    }
    if HUGE_MEMORY.contains(&a.id) {
        println!("smoke skipped (needs more than 13 GB RAM) {}", a.id);
        return;
    }
    if UPSTREAM_NEVER_ENDS.contains(&a.id) {
        println!(
            "smoke skipped (upstream keygen never ends, owner decision pending) {}",
            a.id
        );
        return;
    }
    smoke(a, &inst);
    // Every value of every enum parameter (others at default) must instantiate, stay
    // within the declared sizes and behave; an unknown value must be an error.
    for spec in a.params {
        let nextssl_core::ParamType::Enum(values) = spec.ty else {
            return;
        };
        for v in values {
            let p = a
                .smoke_params()
                .with(spec.name, Value::Str((*v).to_string()));
            let inst = instantiate_in(all(), Policy::Any, a.id, &p)
                .unwrap_or_else(|e| panic!("{} {}={v}: {e}", a.id, spec.name));
            check_sizes(a, &inst).unwrap_or_else(|e| panic!("{} {}={v}: {e}", a.id, spec.name));
            smoke(a, &inst);
        }
        let bad = a
            .smoke_params()
            .with(spec.name, Value::Str("no-such-value".into()));
        assert!(
            instantiate_in(all(), Policy::Any, a.id, &bad).is_err(),
            "{}: unknown {} value accepted",
            a.id,
            spec.name
        );
    }
}

/// Runs `f` on a big-stack worker thread so a hang can be reported by a receive timeout.
/// WebAssembly has no threads: there `f` runs inline on the (large-stack) main thread.
#[cfg(not(target_family = "wasm"))]
fn spawn_worker(
    name: String,
    f: impl FnOnce() + Send + 'static,
) -> Option<std::thread::JoinHandle<()>> {
    Some(
        std::thread::Builder::new()
            .name(name)
            .stack_size(WORKER_STACK)
            .spawn(f)
            .expect("spawn"),
    )
}

#[cfg(target_family = "wasm")]
fn spawn_worker(
    _name: String,
    f: impl FnOnce() + Send + 'static,
) -> Option<std::thread::JoinHandle<()>> {
    f();
    None
}

fn join_worker(h: Option<std::thread::JoinHandle<()>>) {
    if let Some(h) = h {
        let _ = h.join();
    }
}

/// The smoke loop is split into SMOKE_PARTS tests (algorithm i goes to part i % SMOKE_PARTS) so a
/// runner that starts every test in its own process (tools/testrun.py) runs the parts in parallel.
/// wasm32 has no threads, so one test over the whole catalog ran alone for 2786 s in wasmtime
/// (CI run 45679985523, limit 3600 s). Every algorithm is still checked exactly once.
const SMOKE_PARTS: usize = 8;

macro_rules! smoke_parts {
    ($($name:ident = $part:expr;)*) => {
        $(
            #[test]
            fn $name() {
                smoke_part($part);
            }
        )*
    };
}

smoke_parts! {
    every_algorithm_instantiates_with_metadata_sizes_and_behaves_part0 = 0;
    every_algorithm_instantiates_with_metadata_sizes_and_behaves_part1 = 1;
    every_algorithm_instantiates_with_metadata_sizes_and_behaves_part2 = 2;
    every_algorithm_instantiates_with_metadata_sizes_and_behaves_part3 = 3;
    every_algorithm_instantiates_with_metadata_sizes_and_behaves_part4 = 4;
    every_algorithm_instantiates_with_metadata_sizes_and_behaves_part5 = 5;
    every_algorithm_instantiates_with_metadata_sizes_and_behaves_part6 = 6;
    every_algorithm_instantiates_with_metadata_sizes_and_behaves_part7 = 7;
}

/// The parts together cover the catalog: every part asserts that each of its algorithms passed, so
/// the kinds exercised by all parts are exactly the registered kinds counted here.
#[test]
fn every_algorithm_instantiates_with_metadata_sizes_and_behaves_kinds() {
    let kinds: BTreeSet<&str> = all().iter().map(|a| a.kind.as_str()).collect();
    println!("kinds registered: {kinds:?}");
    if full_catalog() {
        assert!(kinds.len() >= 10, "too few kinds registered: {kinds:?}");
    }
}

fn smoke_part(part: usize) {
    // Triage aid: KAT_SKIP=id1,id2 leaves those algorithms out of this smoke loop (unset = none).
    let skip = std::env::var("KAT_SKIP").unwrap_or_default();
    let todo: Vec<&'static AlgoInfo> = all()
        .iter()
        .enumerate()
        .filter(|(i, _)| i % SMOKE_PARTS == part)
        .map(|(_, a)| a)
        .filter(|a| {
            !skip.split(',').any(|s| s == a.id) && selected(a.id) && !smoke_done().contains(a.id)
        })
        .collect();
    // One algorithm per worker, each with its own timeout; part_jobs() at once.
    let run = |a: &'static AlgoInfo| -> Result<(), String> {
        if std::env::var_os("KAT_TRACE").is_some() {
            println!("smoke {}", a.id);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let h = spawn_worker(a.id.to_string(), move || {
            let r = std::panic::catch_unwind(|| check_one(a));
            let _ = tx.send(r.map_err(|e| {
                e.downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "panic".into())
            }));
        });
        let r = match wait_reporting(&rx, a.id) {
            Some(Ok(())) => {
                join_worker(h);
                // Read by tools/testrun.py (per-algorithm smoke cache, see `smoke_done`).
                println!("[smoke-ok] {}", a.id);
                Ok(())
            }
            Some(Err(m)) => {
                eprintln!("[fail] {}: {m}", a.id);
                Err(format!("{}: {m}", a.id))
            }
            None => Err(format!("{}: HANG (> {:?})", a.id, PER_ALGO_TIMEOUT)),
        };
        // With parallel parts, "started but never finished" names a crash exactly.
        if std::env::var_os("KAT_TRACE").is_some() {
            println!("smoked {}", a.id);
        }
        r
    };
    let results: Vec<(&'static AlgoInfo, Result<(), String>)> = run_pool(&todo, part_jobs(), run);
    let mut kinds = BTreeSet::new();
    let mut failures: Vec<String> = Vec::new();
    for (a, r) in &results {
        match r {
            Ok(()) => {
                kinds.insert(a.kind.as_str());
            }
            Err(m) => failures.push(m.clone()),
        }
    }
    // Same order whatever the number of workers is.
    failures.sort();
    assert_eq!(results.len(), todo.len(), "every selected algorithm ran");
    for f in &failures {
        println!("SMOKE FAIL {f}");
    }
    assert!(
        failures.is_empty(),
        "{} algorithms failed: {failures:?}",
        failures.len()
    );
    // The kinds this part instantiated; the catalog-wide floor is checked in `..._kinds`.
    println!(
        "part {part}: {} algorithms, kinds exercised: {kinds:?}",
        results.len()
    );
}

/// Replays the published-vector files that carry `"replay": "registry"` (AEAD, block cipher,
/// stream cipher and signature verification). Verify-only for signatures, so no randomness is
/// needed. Every mismatch is collected and printed as `KAT FAIL <algo> / <file> / <id>` before
/// the final assert, so one bad vector never hides the others. Expected values are never edited.
fn replay_registry_vector(inst: &Instance, v: &J) -> Result<(), String> {
    let hex = |k: &str| -> Result<Vec<u8>, String> {
        v.get(k)
            .and_then(J::as_str)
            .map(unhex)
            .ok_or_else(|| format!("missing {k}"))
    };
    let skey = |b: &[u8]| {
        SymmetricKey::from_bytes(b, nextssl_core::Len::fixed(b.len())).map_err(|e| e.to_string())
    };
    match inst {
        Instance::PwHash(p) => {
            if v["op"].as_str() != Some("pw_verify") {
                return Err("password hash vectors need op pw_verify".into());
            }
            let pw = hex("password_hex")?;
            let phc = v["phc"].as_str().ok_or("missing phc")?;
            match p.verify(&pw, phc) {
                Ok(true) => {}
                Ok(false) => return Err("password rejected".into()),
                Err(e) => return Err(format!("verify: {e}")),
            }
            if p.verify(b"wrong!", phc) != Ok(false) {
                return Err("wrong password not rejected".into());
            }
            Ok(())
        }
        Instance::Kex(k) => {
            let sk = hex("sk_hex")?;
            let peer = hex("peer_pk_hex")?;
            let ss = hex("ss_hex")?;
            let sk = PrivateKey::from_bytes(&sk, nextssl_core::Len::fixed(sk.len()))
                .map_err(|e| e.to_string())?;
            let n = peer.len();
            let peer = PublicKey::from_vec(peer, nextssl_core::Len::fixed(n))
                .map_err(|e| e.to_string())?;
            let got = k
                .agree_with_rng(&sk, &peer, &mut rng())
                .map_err(|e| format!("agree: {e}"))?;
            same("shared secret", got.as_bytes(), &ss)
        }
        Instance::AeadNsec(c) => {
            let (key, nonce, aad) = (skey(&hex("key_hex")?)?, hex("nonce_hex")?, hex("aad_hex")?);
            let (nsec, pt, ct) = (hex("nsec_hex")?, hex("pt_hex")?, hex("ct_hex")?);
            let got = c
                .seal(&key, &nonce, &nsec, &aad, &pt)
                .map_err(|e| format!("seal: {e}"))?;
            if got != ct {
                return Err(format!(
                    "seal mismatch: got {}",
                    got.iter().map(|b| format!("{b:02x}")).collect::<String>()
                ));
            }
            let (back, ns) = c
                .open(&key, &nonce, &aad, &ct)
                .map_err(|e| format!("open: {e}"))?;
            if back[..] != pt[..] || ns[..] != nsec[..] {
                return Err("open returned a different plaintext or secret message number".into());
            }
            Ok(())
        }
        Instance::Aead(c) => {
            let (key, nonce, aad) = (skey(&hex("key_hex")?)?, hex("nonce_hex")?, hex("aad_hex")?);
            let (pt, ct) = (hex("pt_hex")?, hex("ct_hex")?);
            let got = c
                .seal(&key, &nonce, &aad, &pt)
                .map_err(|e| format!("seal: {e}"))?;
            if got != ct {
                return Err(format!(
                    "seal mismatch: got {}",
                    got.iter().map(|b| format!("{b:02x}")).collect::<String>()
                ));
            }
            let back = c
                .open(&key, &nonce, &aad, &ct)
                .map_err(|e| format!("open: {e}"))?;
            if back[..] != pt[..] {
                return Err("open returned a different plaintext".into());
            }
            Ok(())
        }
        Instance::Prng(g) => {
            let (seed, want) = (hex("seed_hex")?, hex("out_hex")?);
            let mut out = vec![0u8; want.len()];
            g.generate(&seed, &mut out)
                .map_err(|e| format!("generate: {e}"))?;
            if out != want {
                return Err("generator output mismatch".into());
            }
            Ok(())
        }
        Instance::BlockCipher(b) => {
            let (key, pt, ct) = (skey(&hex("key_hex")?)?, hex("pt_hex")?, hex("ct_hex")?);
            let mut blk = pt.clone();
            b.encrypt_block(&key, &mut blk)
                .map_err(|e| format!("encrypt: {e}"))?;
            if blk != ct {
                return Err(format!(
                    "encrypt mismatch: got {}",
                    blk.iter().map(|b| format!("{b:02x}")).collect::<String>()
                ));
            }
            if v.get("encrypt_only").and_then(J::as_bool) == Some(true) {
                return Ok(());
            }
            b.decrypt_block(&key, &mut blk)
                .map_err(|e| format!("decrypt: {e}"))?;
            if blk != pt {
                return Err("decrypt did not return the plaintext".into());
            }
            Ok(())
        }
        Instance::StreamCipher(c) => {
            let (key, nonce, data, out) = (
                skey(&hex("key_hex")?)?,
                hex("nonce_hex")?,
                hex("data_hex")?,
                hex("out_hex")?,
            );
            let mut buf = data.clone();
            c.apply_keystream(&key, &nonce, &mut buf)
                .map_err(|e| e.to_string())?;
            if buf != out {
                return Err(format!(
                    "keystream mismatch: got {}",
                    buf.iter().map(|b| format!("{b:02x}")).collect::<String>()
                ));
            }
            Ok(())
        }
        Instance::Sign(g) => {
            let (pk, msg, sig) = (hex("pk_hex")?, hex("msg_hex")?, hex("sig_hex")?);
            let pk = PublicKey::from_vec(pk.clone(), nextssl_core::Len::fixed(pk.len()))
                .map_err(|e| e.to_string())?;
            let sig = Signature::from_vec(sig.clone(), nextssl_core::Len::fixed(sig.len()))
                .map_err(|e| e.to_string())?;
            let sctx = hex("ctx_hex").unwrap_or_default();
            match g.verify(&pk, &msg, &sctx, &sig) {
                Ok(true) => Ok(()),
                Ok(false) => Err("verify returned false for a published signature".into()),
                Err(e) => Err(format!("verify error: {e}")),
            }
        }
        Instance::StatefulSign(g) => {
            let (pk, msg, sig) = (hex("pk_hex")?, hex("msg_hex")?, hex("sig_hex")?);
            let pk = PublicKey::from_vec(pk.clone(), nextssl_core::Len::fixed(pk.len()))
                .map_err(|e| e.to_string())?;
            let sig = Signature::from_vec(sig.clone(), nextssl_core::Len::fixed(sig.len()))
                .map_err(|e| e.to_string())?;
            match g.verify(&pk, &msg, &sig) {
                Ok(true) => Ok(()),
                Ok(false) => Err("verify returned false for a published signature".into()),
                Err(e) => Err(format!("verify error: {e}")),
            }
        }
        Instance::BlockMode(m) => {
            let (key, nonce, pt, ct) = (
                skey(&hex("key_hex")?)?,
                hex("nonce_hex")?,
                hex("pt_hex")?,
                hex("ct_hex")?,
            );
            let got = m
                .encrypt(&key, &nonce, &pt)
                .map_err(|e| format!("encrypt: {e}"))?;
            if got != ct {
                return Err(format!(
                    "encrypt mismatch: got {}",
                    got.iter().map(|b| format!("{b:02x}")).collect::<String>()
                ));
            }
            let back = m
                .decrypt(&key, &nonce, &ct)
                .map_err(|e| format!("decrypt: {e}"))?;
            if back[..] != pt[..] {
                return Err("decrypt did not return the plaintext".into());
            }
            Ok(())
        }
        Instance::Checksum(c) => {
            let (data, want) = (hex("data_hex")?, hex("out_hex")?);
            let mut got = vec![0u8; want.len()];
            c.checksum(&data, &mut got)
                .map_err(|e| format!("checksum: {e}"))?;
            same("checksum", &got, &want)
        }
        Instance::Mac(m) => {
            let (key, msg, want) = (skey(&hex("key_hex")?)?, hex("msg_hex")?, hex("tag_hex")?);
            let mut got = vec![0u8; want.len()];
            m.tag(&key, &msg, &mut got)
                .map_err(|e| format!("tag: {e}"))?;
            same("tag", &got, &want)
        }
        Instance::Xof(x) => {
            let (msg, want) = (hex("msg_hex")?, hex("out_hex")?);
            let mut got = vec![0u8; want.len()];
            x.squeeze(&msg, &mut got)
                .map_err(|e| format!("squeeze: {e}"))?;
            same("output", &got, &want)
        }
        Instance::Kdf(k) => {
            let (ikm, salt, info) = (skey(&hex("key_hex")?)?, hex("salt_hex")?, hex("info_hex")?);
            let want = hex("out_hex")?;
            let mut got = vec![0u8; want.len()];
            k.derive(&ikm, &salt, &info, &mut got)
                .map_err(|e| format!("derive: {e}"))?;
            same("output", &got, &want)
        }
        Instance::Kem(k) => {
            // pk is optional: decapsulation needs sk and ct only (Classic McEliece files leave the 1 MB pk out)
            let pk = hex("pk_hex").ok();
            let (sk, ct, ss) = (hex("sk_hex")?, hex("ct_hex")?, hex("ss_hex")?);
            // a published seed must give the published key pair (keygen_from_seed), where the algorithm takes one;
            // without it the published sk/ct -> ss below is the check
            if let Ok(seed) = hex("seed_hex") {
                let seed = Seed::from_bytes(&seed, nextssl_core::Len::fixed(seed.len()))
                    .map_err(|e| e.to_string())?;
                match k.keygen_from_seed(&seed) {
                    Ok((gpk, gsk)) => {
                        let pk = pk.ok_or("seed_hex needs pk_hex")?;
                        same("public key", gpk.as_bytes(), &pk)?;
                        same("private key", gsk.as_bytes(), &sk)?;
                    }
                    Err(nextssl_core::Error::Unsupported) => {}
                    Err(e) => return Err(format!("keygen_from_seed: {e}")),
                }
            }
            let sk = PrivateKey::from_bytes(&sk, nextssl_core::Len::fixed(sk.len()))
                .map_err(|e| e.to_string())?;
            let n = ct.len();
            let ct =
                Ciphertext::from_vec(ct, nextssl_core::Len::fixed(n)).map_err(|e| e.to_string())?;
            let got = k.decaps(&sk, &ct).map_err(|e| format!("decaps: {e}"))?;
            same("shared secret", got.as_bytes(), &ss)
        }
        Instance::Encoding(e) => {
            // both directions: the published text from the published bytes, and back
            let (data, text) = (hex("data_hex")?, hex("text_hex")?);
            let got = e.encode(&data).map_err(|e| format!("encode: {e}"))?;
            same("encoding", &got, &text)?;
            let back = e.decode(&text).map_err(|e| format!("decode: {e}"))?;
            same("decoding", &back, &data)
        }
        Instance::Pke(p) => {
            let (sk, ct, msg) = (hex("sk_hex")?, hex("ct_hex")?, hex("msg_hex")?);
            let sk = PrivateKey::from_bytes(&sk, nextssl_core::Len::fixed(sk.len()))
                .map_err(|e| e.to_string())?;
            let label = hex("label_hex").unwrap_or_default();
            let got = p
                .decrypt(&sk, &ct, &label)
                .map_err(|e| format!("decrypt: {e}"))?;
            same("plaintext", &got, &msg)
        }
        Instance::HashToCurve(h) => {
            let (msg, dst, want) = (hex("msg_hex")?, hex("dst_hex")?, hex("out_hex")?);
            let got = match v.get("op").and_then(J::as_str) {
                Some("hash") => h.hash(&msg, &dst),
                Some("encode") => h.encode(&msg, &dst),
                _ => return Err("op must be hash or encode".into()),
            }
            .map_err(|e| format!("map: {e}"))?;
            same("point", &got, &want)
        }
        Instance::Oprf(o) => {
            // base mode: the published evaluation and output, then a fresh blinding of the same input,
            // which covers hash-to-group and must end in the same output
            let (sk, input, blind) = (hex("sk_hex")?, hex("input_hex")?, hex("blind_hex")?);
            let (blinded, want_ev) = (hex("blinded_hex")?, hex("evaluated_hex")?);
            let want = hex("out_hex")?;
            let sk = PrivateKey::from_bytes(&sk, nextssl_core::Len::fixed(sk.len()))
                .map_err(|e| e.to_string())?;
            let (pk, _) = o.keygen(&mut rng()).map_err(|e| format!("keygen: {e}"))?;
            let (ev, proof) = o
                .evaluate(&sk, &blinded, &[], &mut rng())
                .map_err(|e| format!("evaluate: {e}"))?;
            same("evaluated element", &ev, &want_ev)?;
            let got = o
                .finalize(&blind, &input, &ev, &proof, &pk, &[])
                .map_err(|e| format!("finalize: {e}"))?;
            same("output", &got, &want)?;
            let (st, bl) = o
                .blind(&input, &mut rng())
                .map_err(|e| format!("blind: {e}"))?;
            let (ev, proof) = o
                .evaluate(&sk, &bl, &[], &mut rng())
                .map_err(|e| format!("evaluate: {e}"))?;
            let got = o
                .finalize(&st, &input, &ev, &proof, &pk, &[])
                .map_err(|e| format!("finalize: {e}"))?;
            same("output after a fresh blinding", &got, &want)
        }
        _ => Err("kind not replayable by the registry harness".into()),
    }
}

/// DRBG vectors: instantiate (`entropy_hex`, `nonce_hex`, `pers_hex`), then `steps` in order:
/// `{"reseed_hex", "add_hex"}` or `{"len", "add_hex", "out_hex"}`; without `out_hex` the output is
/// not published and only the state moves on.
fn replay_drbg_vector(id: &str, v: &J) -> Result<(), String> {
    let hex = |v: &J, k: &str| v.get(k).and_then(J::as_str).map(unhex).unwrap_or_default();
    let mut g = nextssl_registry::new_drbg_in(all(), Policy::Any, id, &params_of(v))
        .map_err(|e| e.to_string())?;
    g.instantiate(
        &hex(v, "entropy_hex"),
        &hex(v, "nonce_hex"),
        &hex(v, "pers_hex"),
    )
    .map_err(|e| format!("instantiate: {e}"))?;
    let mut checked = false;
    for s in v["steps"].as_array().ok_or("missing steps")? {
        let add = hex(s, "add_hex");
        if s.get("reseed_hex").is_some() {
            g.reseed(&hex(s, "reseed_hex"), &add)
                .map_err(|e| format!("reseed: {e}"))?;
            continue;
        }
        let mut out = vec![0u8; s["len"].as_u64().ok_or("missing len")? as usize];
        g.generate(&add, &mut out)
            .map_err(|e| format!("generate: {e}"))?;
        if s.get("out_hex").is_some() {
            same("output", &out, &hex(s, "out_hex"))?;
            checked = true;
        }
    }
    if checked {
        Ok(())
    } else {
        Err("no published output in this vector".into())
    }
}

/// `Ok` when `got` equals the published value, else the first differing bytes in hex.
fn same(what: &str, got: &[u8], want: &[u8]) -> Result<(), String> {
    if got == want {
        return Ok(());
    }
    let h = |b: &[u8]| {
        b.iter()
            .take(32)
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    };
    Err(format!(
        "{what} mismatch: got {}.. want {}..",
        h(got),
        h(want)
    ))
}

/// KAT_TRACE=1 names every file at its start and end: after a crash of C code, the started ones without an end
/// are the suspects.
fn trace(what: &str, id: &str, file: &str) {
    if std::env::var_os("KAT_TRACE").is_some() {
        println!("[{what}] {id} / {file}");
    }
}

#[test]
fn published_kats_replay_through_the_registry() {
    let root = algos_dir();
    let mut ran = 0usize;
    let mut failures: Vec<String> = Vec::new();
    // Every registry-replayed file, then one file per worker (SMOKE_JOBS at once, see jobs()).
    let mut todo: Vec<(&'static AlgoInfo, &'static str)> = Vec::new();
    // Hash and encoding files are replayed by hash_and_encoding_kats_replay_through_the_registry.
    for a in all()
        .iter()
        .filter(|a| selected(a.id) && !is_hash_or_encoding(a))
    {
        #[cfg(miri)]
        if a.c_backed {
            continue;
        }
        for f in a.kat {
            let path = root.join(a.dir).join(f);
            let doc: J = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            if doc.get("replay").and_then(J::as_str) == Some("registry") {
                todo.push((a, *f));
            }
        }
    }
    let files = todo.len();
    let run = |(a, f): (&'static AlgoInfo, &'static str)| -> Option<Vec<String>> {
        trace("start", a.id, f);
        let path = root.join(a.dir).join(f);
        let doc: J = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let vectors = doc["vectors"].as_array().expect("vectors").clone();
        let (id, file) = (a.id, f.to_string());
        let (tx, rx) = std::sync::mpsc::channel();
        let h = spawn_worker(format!("kat-{id}"), move || {
            let mut out: Vec<String> = Vec::new();
            let a = all().iter().find(|x| x.id == id).unwrap();
            for v in &vectors {
                let name = v["id"].as_str().unwrap_or("?").to_string();
                let params = if v.get("params").is_some() {
                    typed_params(a, params_of(v))
                } else {
                    a.smoke_params()
                };
                let r = match instantiate_in(all(), Policy::Any, a.id, &params) {
                    Ok(inst) => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        if a.kind == Kind::Drbg {
                            replay_drbg_vector(a.id, v)
                        } else {
                            replay_registry_vector(&inst, v)
                        }
                    }))
                    .unwrap_or_else(|_| Err("panic".into())),
                    Err(e) => Err(format!("instantiate: {e}")),
                };
                match r {
                    Ok(()) => out.push(format!("ok {name}")),
                    Err(m) => out.push(format!("KAT FAIL {} / {} / {name}: {m}", a.id, file)),
                }
            }
            let _ = tx.send(out);
        });
        let r = wait_reporting(&rx, &format!("{} / {f}", a.id));
        if r.is_some() {
            join_worker(h);
        }
        trace("done", a.id, f);
        r
    };
    for ((a, f), r) in run_pool(&todo, jobs(), run) {
        match r {
            Some(lines) => {
                for l in lines {
                    ran += 1;
                    if !l.starts_with("ok ") {
                        println!("{l}");
                        failures.push(l);
                    }
                }
            }
            None => failures.push(format!("KAT FAIL {} / {f}: HANG", a.id)),
        }
    }
    println!(
        "published KATs: {files} files, {ran} vectors replayed, {} failed",
        failures.len()
    );
    // The floor guards the full catalog; a KAT_ONLY subset may legitimately have fewer files.
    if full_catalog() {
        let done_files = done_kat_docs(|_| true)
            .iter()
            .filter(|d| d.get("replay").and_then(J::as_str) == Some("registry"))
            .count();
        let files = files + done_files;
        assert!(files >= 20, "suspiciously few published KAT files: {files}");
    }
    assert!(
        failures.is_empty(),
        "{} published KAT vectors failed",
        failures.len()
    );
}

#[test]
fn os_entropy_and_drbg_are_registered_and_work() {
    use nextssl_registry::{new_drbg_in, new_rng_in};
    let mut r = new_rng_in(all(), Policy::Any, "os-entropy", &Params::new()).unwrap();
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    r.fill(&mut a).unwrap();
    r.fill(&mut b).unwrap();
    assert_ne!(a, b);
    let d = new_drbg_in(all(), Policy::Any, "hmac-drbg-sha256", &Params::new()).unwrap();
    let mut d = d;
    let mut out = [0u8; 16];
    assert_eq!(d.generate(b"", &mut out), Err(Error::NotInstantiated));
    let seed_len = all()
        .iter()
        .find(|x| x.id == "hmac-drbg-sha256")
        .unwrap()
        .sizes
        .seed
        .unwrap()
        .min();
    d.instantiate(&vec![1u8; seed_len], b"nonce-nonce-nonce", b"")
        .unwrap();
    d.generate(b"", &mut out).unwrap();
    assert_ne!(out, [0u8; 16]);
}

/// Differential check against reference libraries (OpenSSL through PyCA `cryptography`, libsodium
/// through PyNaCl, PyCryptodome, argon2-cffi, Python's hashlib/hmac/base64). `tools/diffvec.py gen`
/// writes fresh random vectors computed by those libraries into `NEXTSSL_DIFF_DIR`, one JSON file
/// per algorithm (`{"algorithm", "reference", "vectors"}`); this test runs every vector through
/// the registry. A vector without `op` uses the published-KAT format (`replay_registry_vector`);
/// the other ops:
/// - `hash`: `msg_hex` -> `out_hex` (with `params`);
/// - `sign_seed`: our key pair from the reference seed must equal its `pk_hex`; its signature
///   must verify; with `"deterministic": true` our signature must equal it byte for byte;
/// - `kem_seed`: our key pair from the reference seed must equal its `pk_hex`, our decapsulation
///   of its `ct_hex` must give its `ss_hex`;
/// - `pw_verify`: our verify accepts the reference PHC string; `pw_derive`: raw output equal.
///
/// Our own outputs go the other way: with `NEXTSSL_DIFF_OUT` set, `kem_seed` also encapsulates to
/// the reference key and `sign_seed` signs a fresh message, and `pw_verify` hashes the password;
/// these are written to `NEXTSSL_DIFF_OUT/<id>.json` for `tools/diffvec.py check`, which runs the
/// reference library on them. Without `NEXTSSL_DIFF_DIR` the test does nothing.
#[test]
fn differential_vectors_from_reference_libraries() {
    let Some(dir) = std::env::var_os("NEXTSSL_DIFF_DIR") else {
        return;
    };
    let out_dir = std::env::var_os("NEXTSSL_DIFF_OUT").map(PathBuf::from);
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("NEXTSSL_DIFF_DIR")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let (mut ran, mut failures) = (0usize, Vec::<String>::new());
    for path in &files {
        let doc: J = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let id = doc["algorithm"].as_str().expect("algorithm").to_string();
        if !selected(&id) {
            continue;
        }
        let Some(a) = all().iter().find(|x| x.id == id) else {
            failures.push(format!("DIFF FAIL {id}: not in the registry"));
            continue;
        };
        let vectors = doc["vectors"].as_array().expect("vectors").clone();
        let want_ours = out_dir.is_some();
        let (tx, rx) = std::sync::mpsc::channel();
        let h = spawn_worker(format!("diff-{id}"), move || {
            let mut lines = Vec::new();
            let mut ours = Vec::new();
            for v in &vectors {
                let name = v["id"].as_str().unwrap_or("?").to_string();
                let params = if v.get("params").is_some() {
                    typed_params(a, params_of(v))
                } else {
                    a.smoke_params()
                };
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    diff_vector(a, &params, v, want_ours, &mut ours)
                }))
                .unwrap_or_else(|_| Err("panic".into()));
                lines.push(match r {
                    Ok(()) => format!("ok {name}"),
                    Err(m) => format!("DIFF FAIL {} / {name}: {m}", a.id),
                });
            }
            let _ = tx.send((lines, ours));
        });
        match wait_reporting(&rx, &id) {
            Some((lines, ours)) => {
                join_worker(h);
                for l in lines {
                    ran += 1;
                    if !l.starts_with("ok ") {
                        println!("{l}");
                        failures.push(l);
                    }
                }
                if let (Some(o), false) = (&out_dir, ours.is_empty()) {
                    std::fs::create_dir_all(o).unwrap();
                    let doc = serde_json::json!({"algorithm": id, "vectors": ours});
                    std::fs::write(o.join(format!("{id}.json")), doc.to_string()).unwrap();
                }
            }
            None => failures.push(format!("DIFF FAIL {id}: HANG")),
        }
    }
    println!(
        "differential: {} files, {ran} vectors, {} failed",
        files.len(),
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "{} differential vectors failed",
        failures.len()
    );
}

fn diff_vector(
    a: &AlgoInfo,
    params: &Params,
    v: &J,
    want_ours: bool,
    ours: &mut Vec<J>,
) -> Result<(), String> {
    use nextssl_registry::new_rng_in;
    let hex = |k: &str| -> Result<Vec<u8>, String> {
        v.get(k)
            .and_then(J::as_str)
            .map(unhex)
            .ok_or_else(|| format!("missing {k}"))
    };
    let h = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let op = v.get("op").and_then(J::as_str).unwrap_or("");
    if op == "hash" {
        let got = hash_in(all(), Policy::Any, a.id, params, &hex("msg_hex")?)
            .map_err(|e| format!("hash: {e}"))?;
        return same("digest", &got, &hex("out_hex")?);
    }
    let inst = instantiate_in(all(), Policy::Any, a.id, params)
        .map_err(|e| format!("instantiate: {e}"))?;
    let os = || new_rng_in(all(), Policy::Any, "os-entropy", &Params::new()).unwrap();
    let seed_of = |b: &[u8]| {
        Seed::from_bytes(b, nextssl_core::Len::fixed(b.len())).map_err(|e| e.to_string())
    };
    match (op, &inst) {
        ("sign_seed", Instance::Sign(g)) => {
            let (seed, msg) = (hex("seed_hex")?, hex("msg_hex")?);
            let ctx = hex("ctx_hex").unwrap_or_default();
            let (gpk, gsk) = g
                .keygen_from_seed(&seed_of(&seed)?)
                .map_err(|e| format!("keygen_from_seed: {e}"))?;
            if let Ok(pk) = hex("pk_hex") {
                same("public key from seed", gpk.as_bytes(), &pk)?;
            }
            if let Ok(sig) = hex("sig_hex") {
                let n = sig.len();
                let s = Signature::from_vec(sig.clone(), nextssl_core::Len::fixed(n))
                    .map_err(|e| e.to_string())?;
                match g.verify(&gpk, &msg, &ctx, &s) {
                    Ok(true) => {}
                    Ok(false) => return Err("reference signature does not verify".into()),
                    Err(e) => return Err(format!("verify error: {e}")),
                }
                if v.get("deterministic").and_then(J::as_bool) == Some(true) {
                    let mine = g
                        .sign(&gsk, &msg, &ctx, &mut *os())
                        .map_err(|e| format!("sign: {e}"))?;
                    same("deterministic signature", mine.as_bytes(), &sig)?;
                }
            }
            if want_ours {
                let m: Vec<u8> = (0..97u8)
                    .map(|i| i.wrapping_mul(37) ^ msg.len() as u8)
                    .collect();
                let sig = g
                    .sign(&gsk, &m, &ctx, &mut *os())
                    .map_err(|e| format!("sign: {e}"))?;
                ours.push(
                    serde_json::json!({"op": "sign", "id": v["id"], "pk_hex": h(gpk.as_bytes()),
                    "msg_hex": h(&m), "ctx_hex": h(&ctx), "sig_hex": h(sig.as_bytes())}),
                );
            }
            Ok(())
        }
        ("kem_seed", Instance::Kem(k)) => {
            let (seed, pk, ct, ss) = (
                hex("seed_hex")?,
                hex("pk_hex")?,
                hex("ct_hex")?,
                hex("ss_hex")?,
            );
            let (gpk, gsk) = k
                .keygen_from_seed(&seed_of(&seed)?)
                .map_err(|e| format!("keygen_from_seed: {e}"))?;
            same("public key from seed", gpk.as_bytes(), &pk)?;
            let n = ct.len();
            let ct =
                Ciphertext::from_vec(ct, nextssl_core::Len::fixed(n)).map_err(|e| e.to_string())?;
            let got = k.decaps(&gsk, &ct).map_err(|e| format!("decaps: {e}"))?;
            same("shared secret", got.as_bytes(), &ss)?;
            if want_ours {
                let (c, s) = k
                    .encaps(&gpk, &mut *os())
                    .map_err(|e| format!("encaps: {e}"))?;
                ours.push(
                    serde_json::json!({"op": "kem", "id": v["id"], "seed_hex": h(&seed),
                    "ct_hex": h(c.as_bytes()), "ss_hex": h(s.as_bytes())}),
                );
            }
            Ok(())
        }
        ("pw_verify", Instance::PwHash(p)) => {
            let pw = hex("password_hex")?;
            let phc = v["phc"].as_str().ok_or("missing phc")?;
            match p.verify(&pw, phc) {
                Ok(true) => {}
                Ok(false) => return Err("reference PHC string rejected (wrong password)".into()),
                Err(e) => return Err(format!("verify error: {e}")),
            }
            if p.verify(b"not the password", phc) != Ok(false) {
                return Err("wrong password not rejected".into());
            }
            if want_ours {
                let salt = hex("salt_hex")?;
                let mine = p.hash(&pw, &salt).map_err(|e| format!("hash: {e}"))?;
                ours.push(serde_json::json!({"op": "phc", "id": v["id"], "password_hex": h(&pw), "phc": mine}));
            }
            Ok(())
        }
        ("pw_derive", Instance::PwHash(p)) => {
            let (pw, salt, want) = (hex("password_hex")?, hex("salt_hex")?, hex("out_hex")?);
            let mut got = vec![0u8; want.len()];
            p.derive(&pw, &salt, &mut got)
                .map_err(|e| format!("derive: {e}"))?;
            same("derived", &got, &want)
        }
        // the reference only has a longer tag (libsodium AEGIS: 256-bit): the ciphertext part is compared
        ("aead_ct", Instance::Aead(c)) => {
            let key = hex("key_hex")?;
            let key = SymmetricKey::from_bytes(&key, nextssl_core::Len::fixed(key.len()))
                .map_err(|e| e.to_string())?;
            let (nonce, aad, pt, ct) = (
                hex("nonce_hex")?,
                hex("aad_hex")?,
                hex("pt_hex")?,
                hex("ct_hex")?,
            );
            let got = c
                .seal(&key, &nonce, &aad, &pt)
                .map_err(|e| format!("seal: {e}"))?;
            same("ciphertext (tag not compared)", &got[..pt.len()], &ct)?;
            let back = c
                .open(&key, &nonce, &aad, &got)
                .map_err(|e| format!("open: {e}"))?;
            same("plaintext", &back, &pt)
        }
        ("", _) => replay_registry_vector(&inst, v),
        (op, _) => Err(format!("op {op} does not fit this kind")),
    }
}
