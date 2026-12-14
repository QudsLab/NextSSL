//! Adapter: RustCrypto `k12` `CustomRefKt256` (KT256, RFC 9861) -> nextssl `Xof`.
//! Parameter `custom` is the customization string C (default empty, at most 1 MiB). Output length is
//! free (an XOF): a shorter request is a prefix of a longer one. Upstream is safe Rust; so is this glue.

use k12::{CustomRefKt256, ExtendableOutput, Update, XofReader};
use nextssl_core::{Len, Params, Result, Xof};

const MAX_CUSTOM: usize = 1 << 20;

struct Impl {
    custom: Vec<u8>,
}

impl Xof for Impl {
    fn squeeze(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        Len::range(1, usize::MAX).check("out", out.len())?;
        let mut h = CustomRefKt256::new_customized(&self.custom);
        h.update(data);
        h.finalize_xof().read(out);
        Ok(())
    }
}

/// Registry constructor. Optional parameter `custom` (0..=1 MiB).
pub fn new(params: &Params) -> Result<Box<dyn Xof>> {
    let custom = params.opt_bytes("custom")?.unwrap_or(&[]);
    nextssl_core::check_len("custom", custom.len(), 0, MAX_CUSTOM)?;
    Ok(Box::new(Impl {
        custom: custom.to_vec(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextssl_core::Error;
    use serde_json::Value as J;
    use std::path::PathBuf;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len() % 2 == 0, "odd hex length");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    /// RFC 9861 section 5: ptn(n) repeats `00 01 .. FA` and is cut to n bytes.
    fn ptn(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    /// `<name>_hex` (explicit bytes) or `<name>_ptn` (pattern length).
    fn field(v: &J, name: &str) -> Vec<u8> {
        if let Some(h) = v.get(format!("{name}_hex")).and_then(J::as_str) {
            unhex(h)
        } else {
            ptn(v[format!("{name}_ptn")].as_u64().expect("ptn length") as usize)
        }
    }

    fn load(name: &str) -> J {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    #[test]
    fn kats() {
        let doc = load("kt256.json");
        assert_eq!(doc["algorithm"], "kt256");
        let mut n = 0;
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let msg = field(v, "msg");
            let custom = field(v, "custom");
            let want = unhex(v["out_hex"].as_str().unwrap());
            let x = new(&Params::new().with("custom", nextssl_core::Value::Bytes(custom))).unwrap();
            if v.get("out_tail").and_then(J::as_bool) == Some(true) {
                // The RFC prints only the last bytes of a long output.
                let total = v["out_len"].as_u64().unwrap() as usize;
                let mut got = vec![0u8; total];
                x.squeeze(&msg, &mut got).unwrap();
                assert_eq!(got[total - want.len()..], want[..], "{id} tail");
            } else {
                let mut got = vec![0u8; want.len()];
                x.squeeze(&msg, &mut got).unwrap();
                assert_eq!(got, want, "{id}");
                // Prefix property: a shorter request is a prefix of a longer one.
                let mut shorter = vec![0u8; want.len() - 1];
                x.squeeze(&msg, &mut shorter).unwrap();
                assert_eq!(shorter, want[..want.len() - 1], "{id} prefix");
            }
            n += 1;
        }
        assert!(n >= 18);
    }

    #[test]
    fn empty_output_is_refused() {
        let x = new(&Params::new()).unwrap();
        assert!(matches!(
            x.squeeze(b"abc", &mut []),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    fn oversized_custom_is_refused() {
        let big = nextssl_core::Value::Bytes(vec![0u8; MAX_CUSTOM + 1]);
        assert!(new(&Params::new().with("custom", big)).is_err());
    }
}
