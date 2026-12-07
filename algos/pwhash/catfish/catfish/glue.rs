//! Adapter: Catfish (PHC entry point, verbatim reference C) -> nextssl `PwHash`.
//! Generated wiring, no crypto logic. Tier `unverified`: root API only.
//!
//! Policy (the DoS guard, applied to `new`, `derive` and to a PHC string read by `verify`, before any work):
//! `t_cost` 1..=8, `m_cost` 1..=2048 (the upstream keeps `m_cost` * 128 bytes on the stack), salt exactly 16 bytes,
//! password 0..=128 bytes (the upstream copies it into a fixed block), output exactly 32 bytes.
//! PHC form: `$catfish$t=<n>,m=<n>$<salt>$<hash>` (NextSSL framing, strict parser in `nextssl_core::phc`).

use core::ffi::{c_int, c_void};
use nextssl_core::phc::{self, PhcParam, PhcSpec};
use nextssl_core::{
    ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value, Zeroizing,
};

const T_MIN: u32 = 1;
const T_MAX: u32 = 8;
const T_DEF: u32 = 2;
const M_MIN: u32 = 1;
const M_MAX: u32 = 2048;
const M_DEF: u32 = 1024;
const SALT_MIN: usize = 16;
const SALT_MAX: usize = 16;
const PW_MIN: usize = 0;
const PW_MAX: usize = 128;
const OUT_MIN: usize = 32;
const OUT_MAX: usize = 32;
const OUT_DEF: u32 = 32;

const PHC: PhcSpec = PhcSpec {
    id: "catfish",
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
        #[link_name = "nextssl__catfish__derive"]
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
    if len % 32 != 0 {
        return Err(Error::InvalidLength {
            what: "out",
            got: len,
            min: OUT_MIN,
            max: OUT_MAX,
        });
    }
    Ok(())
}

/// Raw call. Callers have already validated `cost`, password, `salt` and `out.len()`.
fn run(cost: Cost, password: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
    if ffi::run(cost, password, salt, out) {
        Ok(())
    } else {
        Err(Error::Backend("catfish failed"))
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

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    #[ignore = "deep test (~117 s in CI): run with --ignored"]
    #[cfg_attr(miri, ignore)]
    fn package_test_vectors() {
        let h = new(&Params::new()).unwrap();
        for (pw, salt, tag) in [
            (
                "",
                "b6820070b03989ca1d380c763c7b444d",
                "6bf8443a5cb3f301aa3a159f715c3460a9359f04c5ac638035fdcbfacd37d896",
            ),
            (
                "26",
                "f87d8bd34d438180488b08a05caf0ce5",
                "80cae40c8b3ff9dc3756e4a5673b23fe1b68a4cb238877c719f4ced0c0a490a4",
            ),
            (
                "96b36a",
                "7fe77257edc2bea9f8d02aab40e83ac0",
                "c089fdec654843d812ff9f57ed0e5cfe4a61d72f9adafc6d6732657e02b9f26a",
            ),
            (
                "4715d72900e4634451a0870188777743c8b8adf22e62ec02630bbe477fd6b9978d9ff68adf6a55033e45b9ccde42117ad963f2567ccdd4883c29da8288d88967",
                "dc5efa3a37703f2fb23c7082f6922175",
                "b6985d0313620cf3dd4a70acf8e7fb91004bb4755ea94a3f7c434b19c6d033f4",
            ),
            (
                "78246a7d727e35376999fac6aaebcaca0af25cdc8c2201b089670f2aae9522080696569cffa80f5755524d0816dd8ec46ef253331fe8cacefb5b2377e9256ec28d7c17a9071c7464693dd44b7bcda4c7ee198207cc26993ae1c90812dc78f53eef0bcc64cf2bc243ed3bed778d5339b9ed79a471d5629614c6c4e969c8a7ad",
                "2e71b785248d39c3a0a3518959e1e120",
                "83e5e7abd19bb19f37fb5b1fd1d14f75c7881f15cc3ac6dc2d685ddd6373d2b6",
            ),
            (
                "2ba5faeaf14fbdbe436af6465c8edb2524c617a37ad6b00c0c16769ff470911cfa6a9965c0e37b6f446d4e8f0ec03adbbd121ac6ca10b6b14e5b7e5e97cb55b5f95ba365d6a0fdd7b640fea1851b7f4dbc2b81d15ed6eb0efb5db00af8b4a2b38d67f514a98ceb4e1ca9c29cd8b0c1c685def88dcba4070bf026b289ef007c13",
                "3eaff7a0680e7edc72fccc8d1fc0ed16",
                "6464a43490d4be6e089a0e87a719cded5ee288b060f553050437f6ae3d3ee5d7",
            ),
        ] {
            let mut out = [0u8; 32];
            h.derive(&hex(pw), &hex(salt), &mut out).unwrap();
            assert_eq!(out.to_vec(), hex(tag));
        }
    }

    fn good_cost() -> Params {
        Params::new()
            .with("t_cost", Value::U32(T_DEF))
            .with("m_cost", Value::U32(M_DEF))
    }

    #[test]
    fn sizes_match_metadata() {
        let s = new(&Params::new()).unwrap().sizes();
        assert_eq!(s.salt, Some(Len::range(SALT_MIN, SALT_MAX)));
        assert_eq!(s.out, Some(Len::range(OUT_MIN, OUT_MAX)));
    }

    #[test]
    #[ignore = "deep test (~98 s in CI): run with --ignored"]
    fn default_round_trip() {
        let h = new(&Params::new()).unwrap();
        let salt = [7u8; 16];
        let pw = [b'p'; 8];
        let phc = h.hash(&pw, &salt).unwrap();
        assert!(phc.starts_with("$catfish$t="));
        assert!(h.verify(&pw, &phc).unwrap());
        let mut wrong = pw.to_vec();
        wrong[0] ^= 1;
        assert!(!h.verify(&wrong, &phc).unwrap());
        let mut a = vec![0u8; OUT_DEF as usize];
        let mut b = vec![0u8; OUT_DEF as usize];
        h.derive(&pw, &salt, &mut a).unwrap();
        h.derive(&pw, &salt, &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn input_and_param_limits() {
        let h = new(&Params::new()).unwrap();
        let ok_salt = vec![0u8; 16];
        let mut out = vec![0u8; OUT_DEF as usize];
        assert!(matches!(
            h.derive(b"pw", &[0u8; SALT_MAX + 1], &mut out),
            Err(Error::InvalidLength { what: "salt", .. })
        ));
        if SALT_MIN != 0 {
            assert!(matches!(
                h.derive(b"pw", &vec![0u8; SALT_MIN.saturating_sub(1)], &mut out),
                Err(Error::InvalidLength { what: "salt", .. })
            ));
        }
        if PW_MIN != 0 {
            assert!(matches!(
                h.derive(&[], &ok_salt, &mut out),
                Err(Error::InvalidLength {
                    what: "password",
                    ..
                })
            ));
        }
        if PW_MAX < 1 << 20 {
            assert!(matches!(
                h.derive(&[b'p'; PW_MAX + 1], &ok_salt, &mut out),
                Err(Error::InvalidLength {
                    what: "password",
                    ..
                })
            ));
        }
        for n in [OUT_MIN.saturating_sub(1), OUT_MAX + 1] {
            assert!(matches!(
                h.derive(b"pw", &ok_salt, &mut vec![0u8; n]),
                Err(Error::InvalidLength { what: "out", .. })
            ));
        }
        let bad = |name: &str, v: u32| new(&good_cost().with(name, Value::U32(v))).err().unwrap();
        if T_MIN != 0 {
            assert!(matches!(
                bad("t_cost", T_MIN.saturating_sub(1)),
                Error::ParamOutOfRange(_)
            ));
        }
        assert!(matches!(
            bad("t_cost", T_MAX + 1),
            Error::ParamOutOfRange(_)
        ));
        if M_MIN != 0 {
            assert!(matches!(
                bad("m_cost", M_MIN.saturating_sub(1)),
                Error::ParamOutOfRange(_)
            ));
        }
        assert!(matches!(
            bad("m_cost", M_MAX + 1),
            Error::ParamOutOfRange(_)
        ));
        assert!(matches!(
            bad("out_len", OUT_MIN as u32 - 1),
            Error::ParamOutOfRange(_)
        ));
        assert!(matches!(
            bad("out_len", OUT_MAX as u32 + 1),
            Error::ParamOutOfRange(_)
        ));
        let unknown = Params::new().with("salt", Value::Bytes(vec![0; 16]));
        assert!(matches!(new(&unknown), Err(Error::ParamUnknown)));
        let wrong_ty = Params::new().with("out_len", Value::U64(32));
        assert!(matches!(new(&wrong_ty), Err(Error::ParamType(_))));
    }

    #[test]
    #[ignore = "deep test (~20 s in CI): run with --ignored"]
    fn hostile_phc_strings_are_rejected_before_any_work() {
        let h = new(&Params::new()).unwrap();
        let s = "c29tZXNhbHRzb21lc2FsdA"; // 16 bytes
        let hs = "CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"; // 32 bytes
        let (t, m) = (T_DEF, M_DEF);
        let ok = format!("$catfish$t={t},m={m}${s}${hs}");
        // Well-formed: parses, wrong password, so Ok(false).
        assert!(!h.verify(b"pw", &ok).unwrap());
        let mut cases = vec![
            format!("$catfish$t={t},m={m}${s}${hs}$"),
            format!("catfish$t={t},m={m}${s}${hs}"),
            format!("$catfish$t={t},m={m}${s}"),
            format!("$other$t={t},m={m}${s}${hs}"),
            format!("$catfish$v=19$t={t},m={m}${s}${hs}"),
            format!("$catfish$t={t}${s}${hs}"),
            format!("$catfish$m={m},t={t}${s}${hs}"),
            format!("$catfish$t={t},m={m},x=1${s}${hs}"),
            format!("$catfish$t={t},m={m} ${s}${hs}"),
            format!("$catfish$t={},m={m}${s}${hs}", T_MAX + 1),
            format!("$catfish$t={t},m={}${s}${hs}", M_MAX + 1),
            format!("$catfish$t=4294967295,m={m}${s}${hs}"),
            format!("$catfish$t={t},m=4294967295${s}${hs}"),
            format!("$catfish$t=0{t},m={m}${s}${hs}"),
            String::new(),
            "$".repeat(5000),
        ];
        if T_MIN != 0 {
            cases.push(format!(
                "$catfish$t={},m={m}${s}${hs}",
                T_MIN.saturating_sub(1)
            ));
        }
        if M_MIN != 0 {
            cases.push(format!(
                "$catfish$t={t},m={}${s}${hs}",
                M_MIN.saturating_sub(1)
            ));
        }
        for c in &cases {
            assert!(h.verify(b"pw", c).is_err(), "must reject: {c:.80}");
        }
        assert!(h.verify(b"pw", "$catfish$é$é$é").is_err());
    }
}
