//! Incremental streams equal the one-shot call (which the KAT test proves) for every hash, XOF
//! and MAC whose glue has a stream path, over splits that cross block boundaries.

use nextssl_core::{Kind, Len, Params, SymmetricKey};
use nextssl_registry::{all, new_hash_in, new_mac_in, new_xof_in, Policy};

fn data() -> Vec<u8> {
    (0..1000u32).map(|i| (i * 31 + 7) as u8).collect()
}

/// Cut points: empty updates, single bytes, and every common block size boundary.
fn parts(d: &[u8]) -> Vec<&[u8]> {
    let cuts = [
        0, 0, 1, 63, 64, 65, 72, 127, 128, 129, 135, 136, 137, 168, 500, 1000,
    ];
    cuts.windows(2).map(|w| &d[w[0]..w[1]]).collect()
}

fn pick(len: Option<Len>, want: usize) -> usize {
    let l = len.expect("declared");
    want.clamp(l.min(), l.max())
}

#[test]
fn streams_equal_one_shot() {
    let d = data();
    let mut streamed = Vec::new();
    for a in all() {
        let p = Params::new();
        let ok = match a.kind {
            Kind::Hash => {
                let Ok(h) = new_hash_in(all(), Policy::Any, a.id, &p) else {
                    continue;
                };
                let Ok(mut s) = h.start() else { continue };
                parts(&d).into_iter().for_each(|x| s.update(x).unwrap());
                let mut got = vec![0u8; h.output_len()];
                s.finish(&mut got).unwrap();
                let mut want = vec![0u8; h.output_len()];
                h.digest(&d, &mut want).unwrap();
                got == want
            }
            Kind::Xof => {
                let Ok(x) = new_xof_in(all(), Policy::Any, a.id, &p) else {
                    continue;
                };
                let Ok(mut s) = x.start() else { continue };
                parts(&d).into_iter().for_each(|x| s.update(x).unwrap());
                let mut got = vec![0u8; 200];
                s.finish(&mut got).unwrap();
                let mut want = vec![0u8; 200];
                x.squeeze(&d, &mut want).unwrap();
                got == want
            }
            Kind::Mac => {
                let Ok(m) = new_mac_in(all(), Policy::Any, a.id, &p) else {
                    continue;
                };
                let sz = m.sizes();
                let kl = pick(sz.key, 32);
                let key: Vec<u8> = (0..kl).map(|i| i as u8 ^ 0x5c).collect();
                let key = SymmetricKey::from_bytes(&key, Len::fixed(kl)).unwrap();
                let Ok(mut s) = m.start(&key) else { continue };
                parts(&d).into_iter().for_each(|x| s.update(x).unwrap());
                let tl = pick(sz.tag, 64);
                let mut got = vec![0u8; tl];
                s.finish(&mut got).unwrap();
                let mut want = vec![0u8; tl];
                m.tag(&key, &d, &mut want).unwrap();
                got == want
            }
            _ => continue,
        };
        assert!(ok, "{}: streamed result differs from one-shot", a.id);
        streamed.push(a.id);
    }
    println!(
        "stream == one-shot: {} ids: {}",
        streamed.len(),
        streamed.join(" ")
    );
    // every glue that has a stream path today; a lower count means one was lost
    assert!(streamed.len() >= 16, "only {} ids stream", streamed.len());
}
