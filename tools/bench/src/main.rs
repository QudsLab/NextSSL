//! Speed of the CommonSSL core ids through the NextSSL trait API (what a user calls), for
//! comparison with `openssl speed` (tools/bench/run.py). Not part of the workspace or CI.
//! Output: one JSON object per line: {"id","op","value","unit"}.

use nextssl_core::{
    Aead, BlockMode, EntropySource, Hash, Kem, Kex, Len, Mac, Result, Sign, StreamCipher,
    SymmetricKey, Xof,
};
use std::time::{Duration, Instant};

mod ids;

pub enum Algo {
    Hash(Box<dyn Hash>),
    Xof(Box<dyn Xof>),
    Mac(Box<dyn Mac>),
    Aead(Box<dyn Aead>),
    Stream(Box<dyn StreamCipher>),
    Mode(Box<dyn BlockMode>),
    Kem(Box<dyn Kem>),
    Sign(Box<dyn Sign>),
    Kex(Box<dyn Kex>),
}

/// Benchmark-only randomness (a counter pattern); never used for real keys.
struct Pattern(u8);
impl EntropySource for Pattern {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        for b in out {
            self.0 = self.0.wrapping_mul(31).wrapping_add(7);
            *b = self.0;
        }
        Ok(())
    }
}

/// Message sizes for the bulk operations (bytes); OpenSSL `speed -bytes N` is run for the same sizes.
const SIZES: [usize; 5] = [16, 256, 1024, 16384, 4 << 20];
const KEY: [u8; 64] = {
    let mut k = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        k[i] = i as u8 + 1;
        i += 1;
    }
    k
};
const TIME: Duration = Duration::from_millis(1000);

fn rate(mut f: impl FnMut()) -> f64 {
    for _ in 0..3 {
        f();
    }
    // The clock is read once per batch, not per call (`openssl speed` uses a timer): at 16 bytes a clock
    // read costs as much as the operation. The batch doubles while it takes under 1 ms.
    let (start, mut n, mut batch) = (Instant::now(), 0u64, 1u64);
    loop {
        let t = Instant::now();
        for _ in 0..batch {
            f();
        }
        n += batch;
        if start.elapsed() >= TIME {
            break;
        }
        if t.elapsed() < Duration::from_millis(1) {
            batch *= 2;
        }
    }
    n as f64 / start.elapsed().as_secs_f64()
}

fn pick(l: Option<Len>, want: usize) -> usize {
    match l {
        Some(l) if l.contains(want) => want,
        Some(l) => l.min(),
        None => 0,
    }
}

fn emit(id: &str, op: &str, value: f64, unit: &str) {
    println!("{{\"id\":\"{id}\",\"op\":\"{op}\",\"value\":{value:.1},\"unit\":\"{unit}\"}}");
}

/// A bulk row measured as `openssl speed`'s EVP_Update_loop does: one context, key and IV set once, every call
/// an update that continues the stream (`streamed` in the output, so tools/bench/run.py drops the (s) mark).
fn mbps_streamed(id: &str, size: usize, ops: f64) {
    let op = if size == 16384 {
        "bulk".to_string()
    } else {
        format!("bulk{size}")
    };
    println!(
        "{{\"id\":\"{id}\",\"op\":\"{op}\",\"value\":{:.1},\"unit\":\"MB/s\",\"streamed\":true}}",
        ops * size as f64 / 1e6
    );
}

/// AEAD modes that `openssl speed` runs through EVP_Update_loop_aead_enc (apps/speed.c: GCM, CCM, OCB, SIV,
/// GCM-SIV), which sets the key again for every message. Other AEADs (chacha20-poly1305) go through
/// EVP_Update_loop there: one context, key set once.
fn rekeys(id: &str) -> bool {
    ["-gcm", "-ccm", "-ocb", "-siv"]
        .iter()
        .any(|m| id.contains(m))
}

/// op "bulk" is 16 KiB (the earlier tables); smaller sizes are "bulk<N>".
fn mbps(id: &str, size: usize, ops: f64) {
    let op = if size == 16384 {
        "bulk".to_string()
    } else {
        format!("bulk{size}")
    };
    emit(id, &op, ops * size as f64 / 1e6, "MB/s");
}

fn main() {
    let only: Vec<String> = std::env::args().skip(1).collect();
    let mut out = vec![0u8; 256];
    for (id, algo) in ids::all() {
        if !only.is_empty() && !only.iter().any(|o| o == id) {
            continue;
        }
        match &algo {
            Algo::Hash(_)
            | Algo::Xof(_)
            | Algo::Mac(_)
            | Algo::Aead(_)
            | Algo::Stream(_)
            | Algo::Mode(_) => {
                for size in SIZES {
                    let data = vec![0x5au8; size];
                    match &algo {
                        Algo::Hash(h) => {
                            let n = h.output_len();
                            mbps(id, size, rate(|| h.digest(&data, &mut out[..n]).unwrap()));
                        }
                        Algo::Xof(x) => {
                            mbps(id, size, rate(|| x.squeeze(&data, &mut out[..64]).unwrap()))
                        }
                        Algo::Mac(m) => {
                            let s = m.sizes();
                            let key = SymmetricKey::from_bytes(
                                &KEY[..pick(s.key, 32)],
                                Len::range(0, 64),
                            )
                            .unwrap();
                            let t = pick(s.tag.or(s.out), 32);
                            // key prepared once, as `openssl speed -hmac` does (EVP_MAC_init with a NULL key)
                            mbps(id, size, {
                                let kd = m.with_key(&key).unwrap();
                                rate(|| kd.tag(&data, &mut out[..t]).unwrap())
                            });
                        }
                        Algo::Aead(a) => {
                            let s = a.sizes();
                            let key = SymmetricKey::from_bytes(
                                &KEY[..pick(s.key, 32)],
                                Len::range(0, 64),
                            )
                            .unwrap();
                            let nonce = vec![1u8; pick(s.nonce, 12)];
                            // in place, as `openssl speed` does: the buffer is encrypted again each round
                            let mut buf = data.clone();
                            mbps(id, size, {
                                if rekeys(id) {
                                    // GCM, CCM, OCB, SIV, GCM-SIV: `openssl speed` (EVP_Update_loop_aead_enc)
                                    // sets key and IV again for every message, so the key schedule is
                                    // timed per message here too.
                                    rate(|| {
                                        let kd = a.with_key(&key).unwrap();
                                        buf.truncate(size);
                                        kd.seal_in_place(&nonce, &[], &mut buf).unwrap()
                                    })
                                } else {
                                    let kd = a.with_key(&key).unwrap();
                                    if let Ok(mut st) = kd.stream(&nonce, &[], true) {
                                        // EVP_Update_loop: one context, key and IV set once, updates only
                                        // (no tag), in place: the same work per call as `openssl speed`
                                        let mut b = data.clone();
                                        mbps_streamed(
                                            id,
                                            size,
                                            rate(|| st.update(&mut b).unwrap()),
                                        );
                                        continue;
                                    }
                                    rate(|| {
                                        buf.truncate(size);
                                        kd.seal_in_place(&nonce, &[], &mut buf).unwrap()
                                    })
                                }
                            });
                        }
                        Algo::Stream(c) => {
                            let s = c.sizes();
                            let key = SymmetricKey::from_bytes(
                                &KEY[..pick(s.key, 32)],
                                Len::range(0, 64),
                            )
                            .unwrap();
                            let nonce = vec![1u8; pick(s.nonce, 12)];
                            let mut buf = data.clone();
                            let kd = c.with_key(&key).unwrap();
                            match kd.stream(&nonce) {
                                // in place on one stream, as `openssl speed` does (EVP_Update_loop)
                                Ok(mut st) => {
                                    mbps_streamed(id, size, rate(|| st.update(&mut buf).unwrap()))
                                }
                                Err(_) => mbps(
                                    id,
                                    size,
                                    rate(|| kd.apply_keystream(&nonce, &mut buf).unwrap()),
                                ),
                            };
                        }
                        Algo::Mode(b) => {
                            let s = b.sizes();
                            let key = SymmetricKey::from_bytes(
                                &KEY[..pick(s.key, 32)],
                                Len::range(0, 64),
                            )
                            .unwrap();
                            let nonce = vec![1u8; pick(s.nonce, 16)];
                            let kd = b.with_key(&key).unwrap();
                            if let Ok(mut st) = kd.stream(&nonce, true) {
                                // in place on one stream, as `openssl speed` does (EVP_Update_loop)
                                let mut buf = data.clone();
                                mbps_streamed(id, size, rate(|| st.update(&mut buf).unwrap()));
                                continue;
                            }
                            mbps(id, size, {
                                {
                                    let mut buf = data.clone();
                                    match kd.encrypt_in_place(&nonce, &mut buf) {
                                        // length-preserving mode: in place, as `openssl speed` does
                                        Ok(()) => {
                                            rate(|| kd.encrypt_in_place(&nonce, &mut buf).unwrap())
                                        }
                                        Err(_) => rate(|| drop(kd.encrypt(&nonce, &data).unwrap())),
                                    }
                                }
                            });
                        }
                        _ => unreachable!(),
                    }
                }
            }
            Algo::Kem(k) => {
                let mut r = Pattern(1);
                emit(
                    id,
                    "keygen",
                    rate(|| drop(k.keygen(&mut r).unwrap())),
                    "ops/s",
                );
                let (pk, sk) = k.keygen(&mut r).unwrap();
                emit(
                    id,
                    "encaps",
                    rate(|| drop(k.encaps(&pk, &mut r).unwrap())),
                    "ops/s",
                );
                let (ct, _) = k.encaps(&pk, &mut r).unwrap();
                emit(
                    id,
                    "decaps",
                    rate(|| drop(k.decaps(&sk, &ct).unwrap())),
                    "ops/s",
                );
            }
            Algo::Kex(k) => {
                // `openssl speed ecdh*`: EVP_PKEY_derive with both keys set once.
                let mut r = Pattern(1);
                let (_, sk) = k.keypair(&mut r).unwrap();
                let (pk, _) = k.keypair(&mut r).unwrap();
                emit(
                    id,
                    "derive",
                    rate(|| drop(k.agree(&sk, &pk).unwrap())),
                    "ops/s",
                );
            }
            Algo::Sign(s) => {
                let mut r = Pattern(1);
                emit(
                    id,
                    "keygen",
                    rate(|| drop(s.keygen(&mut r).unwrap())),
                    "ops/s",
                );
                let (pk, sk) = s.keygen(&mut r).unwrap();
                // `openssl speed` signs and verifies a 32-byte message (SIG_sign_loop: a SHA-256-sized md)
                let msg = [3u8; 32];
                // `openssl speed` signs with an EVP_PKEY that already holds the public key: the prepared
                // key (Sign::signing_key) is the same shape. Algorithms with nothing to prepare sign as before.
                let prepared = s.signing_key(&sk).unwrap();
                emit(
                    id,
                    "sign",
                    match &prepared {
                        Some(k) => rate(|| drop(k.sign(&msg, &[], &mut r).unwrap())),
                        None => rate(|| drop(s.sign(&sk, &msg, &[], &mut r).unwrap())),
                    },
                    "ops/s",
                );
                let sig = s.sign(&sk, &msg, &[], &mut r).unwrap();
                emit(
                    id,
                    "verify",
                    rate(|| assert!(s.verify(&pk, &msg, &[], &sig).unwrap())),
                    "ops/s",
                );
            }
        }
    }
}
