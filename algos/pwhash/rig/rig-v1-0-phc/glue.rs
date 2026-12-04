//! Adapter: Rig v1.0 (PHC entry, C++ reference implementation, BLAKE2b based; verbatim upstream, symbols renamed `nextssl__rig_v1_0_phc__*`) -> nextssl `PwHash`.
//! Glue only, no crypto logic. Tier `unverified`: root API only.
//!
//! Policy (the DoS guard, applied to `new`, `derive` and to a PHC string read by `verify`, before any work or allocation):
//! `t_cost` 1..=8, `m_cost` 1..=22 (memory 120 bytes * 2^m_cost, about 500 MB at 22; upstream allows 31), salt exactly 16 bytes
//! (the upstream copies 16 salt bytes whatever the length), password 0..=1024 bytes, output 16..=64 bytes.
//! PHC form: `$rig-v1-0-phc$t=<n>,m=<n>$<salt>$<hash>` (NextSSL framing, strict parser in `nextssl_core::phc`).

use core::ffi::{c_int, c_void};
use nextssl_core::phc::{self, PhcParam, PhcSpec};
use nextssl_core::{
    ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value, Zeroizing,
};

const T_MIN: u32 = 1;
const T_MAX: u32 = 8;
const T_DEF: u32 = 1;
const M_MIN: u32 = 1;
const M_MAX: u32 = 22;
const M_DEF: u32 = 10;
const SALT_MIN: usize = 16;
const SALT_MAX: usize = 16;
const PW_MIN: usize = 0;
const PW_MAX: usize = 1024;
const OUT_MIN: usize = 16;
const OUT_MAX: usize = 64;
const OUT_DEF: u32 = 32;

const PHC: PhcSpec = PhcSpec {
    id: "rig-v1-0-phc",
    version: None,
    params: &[
        PhcParam {
            name: "t",
            min: T_MIN,
            max: T_MAX,
        },
        PhcParam {
            name: "m",
            min: M_MIN,
            max: M_MAX,
        },
    ],
    salt: Len::range(SALT_MIN, SALT_MAX),
    hash: Len::range(OUT_MIN, OUT_MAX),
};

const SPECS: [ParamSpec; 3] = [
    spec("t_cost", T_MIN, T_MAX, T_DEF),
    spec("m_cost", M_MIN, M_MAX, M_DEF),
    spec("out_len", OUT_MIN as u32, OUT_MAX as u32, OUT_DEF),
];

const fn spec(name: &'static str, min: u32, max: u32, default: u32) -> ParamSpec {
    ParamSpec {
        name,
        ty: ParamType::U32,
        min: min as u64,
        max: max as u64,
        required: false,
        default: Some(default as u64),
    }
}

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__rig_v1_0_phc__derive"]
        #[allow(clippy::too_many_arguments)]
        fn derive(
            pw: *const c_void,
            pwlen: usize,
            salt: *const c_void,
            saltlen: usize,
            t_cost: u32,
            m_cost: u32,
            out: *mut c_void,
            outlen: usize,
        ) -> c_int;
    }

    /// Precondition (checked by callers in this crate): cost, password, salt and output lengths
    /// are within policy.
    #[allow(unsafe_code)]
    pub(super) fn run(cost: super::Cost, pw: &[u8], salt: &[u8], out: &mut [u8]) -> bool {
        // SAFETY: all pointers come from valid slices and are read/written only for the lengths
        // passed alongside them; the callee keeps no pointer after returning. Zero-length slices
        // give non-null aligned pointers, which the callee accepts for length 0. Its allocation is
        // bounded by the policy (`t_cost`, `m_cost`) checked in `Cost::check`.
        let rc = unsafe {
            derive(
                pw.as_ptr().cast(),
                pw.len(),
                salt.as_ptr().cast(),
                salt.len(),
                cost.t,
                cost.m,
                out.as_mut_ptr().cast(),
                out.len(),
            )
        };
        rc == 0
    }
}

#[derive(Clone, Copy)]
struct Cost {
    t: u32,
    m: u32,
}

impl Cost {
    fn check(self) -> Result<()> {
        in_range("t_cost", self.t, T_MIN, T_MAX)?;
        in_range("m_cost", self.m, M_MIN, M_MAX)?;
        Ok(())
    }
}

fn in_range(name: &'static str, v: u32, min: u32, max: u32) -> Result<()> {
    if (min..=max).contains(&v) {
        Ok(())
    } else {
        Err(Error::ParamOutOfRange(name))
    }
}

fn check_salt(salt: &[u8]) -> Result<()> {
    Len::range(SALT_MIN, SALT_MAX).check("salt", salt.len())
}

fn check_password(password: &[u8]) -> Result<()> {
    Len::range(PW_MIN, PW_MAX).check("password", password.len())
}

fn check_out(len: usize) -> Result<()> {
    Len::range(OUT_MIN, OUT_MAX).check("out", len)?;
    Ok(())
}

/// Raw call. Callers have already validated `cost`, password, `salt` and `out.len()`.
fn run(cost: Cost, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
    if ffi::run(cost, password, salt, out) {
        Ok(())
    } else {
        Err(Error::Backend("rig-v1-0-phc failed"))
    }
}

struct Impl {
    cost: Cost,
    out_len: usize,
}

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(Len::range(SALT_MIN, SALT_MAX)),
            out: Some(Len::range(OUT_MIN, OUT_MAX)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        check_out(self.out_len)?;
        let mut out = Zeroizing::new(vec![0u8; self.out_len]);
        self.derive(password, salt, &mut out)?;
        phc::write(&PHC, &[self.cost.t, self.cost.m], salt, &out)
    }

    fn verify(&self, password: &[u8], phc_str: &str) -> Result<bool> {
        check_password(password)?;
        let p = phc::parse(phc_str, &PHC)?;
        let cost = Cost {
            t: p.params[0],
            m: p.params[1],
        };
        // Cross-parameter rules, before any allocation.
        cost.check()?;
        check_salt(&p.salt)?;
        check_out(p.hash.len())?;
        let mut mine = Zeroizing::new(vec![0u8; p.hash.len()]);
        run(cost, password, &p.salt, &mut mine)?;
        Ok(ct_eq(&mine, &p.hash))
    }

    fn derive(&self, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
        check_password(password)?;
        check_salt(salt)?;
        check_out(out.len())?;
        run(self.cost, password, salt, out)
    }
}

fn get(params: &Params, name: &'static str) -> Result<u32> {
    match params.get(name) {
        Some(Value::U32(v)) => Ok(*v),
        _ => Err(Error::ParamType(name)),
    }
}

/// Registry constructor. Parameters: `t_cost`, `m_cost`, `out_len` (all `u32`; defaults and
/// ranges in `algo.toml`). Unknown names and out-of-range values are errors.
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let v = params.validate(&SPECS)?;
    let cost = Cost {
        t: get(&v, "t_cost")?,
        m: get(&v, "m_cost")?,
    };
    cost.check()?;
    let out_len = get(&v, "out_len")? as usize;
    check_out(out_len)?;
    Ok(Box::new(Impl { cost, out_len }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn sizes_match_metadata() {
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.salt, Some(Len::range(SALT_MIN, SALT_MAX)));
        assert_eq!(s.out, Some(Len::range(OUT_MIN, OUT_MAX)));
    }

    /// The designers' test vectors (RIG/testv_rig.txt, 64-byte output, 16-byte ASCII salt), through the registry constructor.
    #[test]
    fn kat_file() {
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join("kat.json");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        assert_eq!(doc["algorithm"], "rig-v1-0-phc");
        let vs = doc["vectors"].as_array().unwrap();
        assert!(!vs.is_empty());
        for v in vs {
            let params = Params::new()
                .with("t_cost", Value::U32(v["t_cost"].as_u64().unwrap() as u32))
                .with("m_cost", Value::U32(v["m_cost"].as_u64().unwrap() as u32))
                .with("out_len", Value::U32(v["out_len"].as_u64().unwrap() as u32));
            let h = new(&params).unwrap();
            let mut out = vec![0u8; v["out_len"].as_u64().unwrap() as usize];
            h.derive(
                &unhex(v["password_hex"].as_str().unwrap()),
                &unhex(v["salt_hex"].as_str().unwrap()),
                &mut out,
            )
            .unwrap();
            assert_eq!(out, unhex(v["out_hex"].as_str().unwrap()), "{}", v["id"]);
        }
    }

    #[test]
    fn round_trip_and_limits() {
        let h = new(&Params::new()).unwrap();
        let salt = [7u8; 16];
        let pw = [b'p'; 8];
        let phc = h.hash(&pw, &salt).unwrap();
        assert!(phc.starts_with("$rig-v1-0-phc$t="));
        assert!(h.verify(&pw, &phc).unwrap());
        assert!(!h.verify(b"wrong", &phc).unwrap());
        let mut o = vec![0u8; 32];
        for bad in [0usize, 15, 17, 64] {
            assert!(
                matches!(
                    h.derive(&pw, &vec![1u8; bad], &mut o),
                    Err(Error::InvalidLength { .. })
                ),
                "salt {bad}"
            );
        }
        assert!(new(&Params::new().with("m_cost", Value::U32(M_MAX + 1))).is_err());
        assert!(new(&Params::new().with("t_cost", Value::U32(0))).is_err());
        assert!(h.derive(&pw, &salt, &mut [0u8; OUT_MAX + 1]).is_err());
    }
}
