//! STROBE v1.0.2 as an extendable-output function: `AD(message)`, then `PRF(output)`. All cryptography is the crate
//! `strobe-rs`; the session starts with the protocol string of the parameters.
//!
//! The other operations of the framework (KEY, send_ENC, recv_ENC, MAC, RATCHET) need a session with state, which the
//! registry has no trait for; the tests replay the published vectors of all of them.

use nextssl_core::{Error, Params, Result, Xof};
use strobe_rs::{SecParam, Strobe};

struct Alg(Strobe);

impl Xof for Alg {
    fn squeeze(&self, data: &[u8], out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Err(Error::InvalidInput("the output is empty"));
        }
        let mut s = self.0.clone();
        s.ad(data, false);
        out.fill(0);
        s.prf(out, false);
        Ok(())
    }
}

/// Registry constructor. Params: `protocol` (str, default "nextssl-strobe-xof"), the domain separation, and `security`
/// (u32, 128 or 256, default 128).
pub fn new(params: &Params) -> Result<Box<dyn Xof>> {
    let level = match params.opt_u32("security")?.unwrap_or(128) {
        128 => SecParam::B128,
        256 => SecParam::B256,
        _ => return Err(Error::ParamOutOfRange("security")),
    };
    let protocol = params.opt_str("protocol")?.unwrap_or("nextssl-strobe-xof");
    if protocol.len() > 1 << 16 {
        return Err(Error::ParamOutOfRange("protocol"));
    }
    Ok(Box::new(Alg(Strobe::new(protocol.as_bytes(), level))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Every operation of the published StrobeGo vectors; recv_MAC fails in them on purpose.
    #[test]
    fn published_sessions() {
        let j: serde_json::Value = serde_json::from_str(include_str!("kat/strobego.json")).unwrap();
        let mut done = 0;
        for v in j["vectors"].as_array().unwrap() {
            assert_eq!(v["security"], 128);
            let mut s = Strobe::new(v["proto"].as_str().unwrap().as_bytes(), SecParam::B128);
            for (i, o) in v["operations"].as_array().unwrap().iter().enumerate() {
                let (meta, more) = (o["meta"].as_bool().unwrap(), o["stream"].as_bool().unwrap());
                let mut d = unhex(&o["input_data"]);
                match (o["name"].as_str().unwrap(), meta) {
                    ("KEY", false) => s.key(&d, more),
                    ("KEY", true) => s.meta_key(&d, more),
                    ("AD", false) => s.ad(&d, more),
                    ("AD", true) => s.meta_ad(&d, more),
                    ("PRF", false) => s.prf(&mut d, more),
                    ("PRF", true) => s.meta_prf(&mut d, more),
                    ("send_ENC", false) => s.send_enc(&mut d, more),
                    ("send_ENC", true) => s.meta_send_enc(&mut d, more),
                    ("recv_ENC", false) => s.recv_enc(&mut d, more),
                    ("recv_ENC", true) => s.meta_recv_enc(&mut d, more),
                    ("send_MAC", false) => s.send_mac(&mut d, more),
                    ("send_MAC", true) => s.meta_send_mac(&mut d, more),
                    ("recv_MAC", false) => {
                        assert!(s.recv_mac::<14>(&d[..].try_into().unwrap()).is_err())
                    }
                    ("recv_MAC", true) => {
                        assert!(s.meta_recv_mac::<14>(&d[..].try_into().unwrap()).is_err())
                    }
                    ("send_CLR", false) => s.send_clr(&d, more),
                    ("send_CLR", true) => s.meta_send_clr(&d, more),
                    ("recv_CLR", false) => s.recv_clr(&d, more),
                    ("recv_CLR", true) => s.meta_recv_clr(&d, more),
                    ("RATCHET", false) => s.ratchet(d.len(), more),
                    ("RATCHET", true) => s.meta_ratchet(d.len(), more),
                    (n, _) => panic!("{n}"),
                }
                if let Some(w) = o.get("output") {
                    assert_eq!(d, unhex(w), "{} operation {i}", v["id"]);
                    done += 1;
                }
            }
        }
        assert!(done > 60, "{done}");
    }
}
