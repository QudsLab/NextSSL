//! Speed of the CommonSSL core ids through the NextSSL trait API (what a user calls), for
//! comparison with `openssl speed` (tools/bench/run.py). Not part of the workspace or CI.
//! Output: one JSON object per line: {"id","op","value","unit"}.

use nextssl_core::{
    Aead, BlockMode, EntropySource, Hash, Kem, Len, Mac, Result, Sign, StreamCipher, SymmetricKey,
    Xof,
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

const BUF: usize = 16384;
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
    let (start, mut n) = (Instant::now(), 0u64);
    while start.elapsed() < TIME {
        f();
        n += 1;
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

fn mbps(id: &str, ops: f64) {
    emit(id, "bulk", ops * BUF as f64 / 1e6, "MB/s");
}

fn main() {
    let only: Vec<String> = std::env::args().skip(1).collect();
    let data = vec![0x5au8; BUF];
    let mut out = vec![0u8; 256];
    for (id, algo) in ids::all() {
        if !only.is_empty() && !only.iter().any(|o| o == id) {
            continue;
        }
        match algo {
            Algo::Hash(h) => {
                let n = h.output_len();
                mbps(id, rate(|| h.digest(&data, &mut out[..n]).unwrap()));
            }
            Algo::Xof(x) => mbps(id, rate(|| x.squeeze(&data, &mut out[..64]).unwrap())),
            Algo::Mac(m) => {
                let s = m.sizes();
                let key =
                    SymmetricKey::from_bytes(&KEY[..pick(s.key, 32)], Len::range(0, 64)).unwrap();
                let t = pick(s.tag.or(s.out), 32);
                mbps(id, rate(|| m.tag(&key, &data, &mut out[..t]).unwrap()));
            }
            Algo::Aead(a) => {
                let s = a.sizes();
                let key =
                    SymmetricKey::from_bytes(&KEY[..pick(s.key, 32)], Len::range(0, 64)).unwrap();
                let nonce = vec![1u8; pick(s.nonce, 12)];
                mbps(id, rate(|| drop(a.seal(&key, &nonce, &[], &data).unwrap())));
            }
            Algo::Stream(c) => {
                let s = c.sizes();
                let key =
                    SymmetricKey::from_bytes(&KEY[..pick(s.key, 32)], Len::range(0, 64)).unwrap();
                let nonce = vec![1u8; pick(s.nonce, 12)];
                let mut buf = data.clone();
                mbps(
                    id,
                    rate(|| c.apply_keystream(&key, &nonce, &mut buf).unwrap()),
                );
            }
            Algo::Mode(b) => {
                let s = b.sizes();
                let key =
                    SymmetricKey::from_bytes(&KEY[..pick(s.key, 32)], Len::range(0, 64)).unwrap();
                let nonce = vec![1u8; pick(s.nonce, 16)];
                mbps(id, rate(|| drop(b.encrypt(&key, &nonce, &data).unwrap())));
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
            Algo::Sign(s) => {
                let mut r = Pattern(1);
                emit(
                    id,
                    "keygen",
                    rate(|| drop(s.keygen(&mut r).unwrap())),
                    "ops/s",
                );
                let (pk, sk) = s.keygen(&mut r).unwrap();
                let msg = [3u8; 64];
                emit(
                    id,
                    "sign",
                    rate(|| drop(s.sign(&sk, &msg, &[], &mut r).unwrap())),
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
