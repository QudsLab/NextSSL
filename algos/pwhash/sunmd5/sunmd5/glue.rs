//! Adapter: Sun MD5 crypt (Solaris `$md5`, libxcrypt's clean-room C implementation, verbatim) -> nextssl `PwHash`.
//! Generated wiring, no crypto logic. Tier `unverified`: root API only. LGPL-2.1 upstream: `copyleft` feature.
//!
//! String form `$md5[,rounds=N]$<salt>$$<22 chars>`. `rounds` is the number of rounds ADDED to the fixed 4096 (0 = no `rounds=`
//! segment, so 4096 in all). Policy, before any work: rounds 0..=1048576, salt 0..=16 characters of `./0-9A-Za-z` (an out-of-alphabet or
//! longer salt is an error, never truncated), password 0..=1024 bytes. `derive` is not offered (the crypt string is the only output form).
//! The upstream keeps no global state; its MD5 scratch is wiped by `shim.c`.

use core::ffi::{c_int, c_void};
use nextssl_core::{
    ct_eq, Error, Len, ParamSpec, ParamType, Params, PwHash, Result, Sizes, Value, Zeroizing,
};

const ROUNDS_MIN: u32 = 0;
const ROUNDS_MAX: u32 = 1_048_576;
const ROUNDS_DEF: u32 = 32_768;
const SALT_MAX: usize = 16;
const PW_MAX: usize = 1024;
const HASH_CHARS: usize = 22;
const OUT_BUF: usize = 128;
const PREFIX: &[u8] = b"$md5";
const ALPHABET: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

const SPECS: [ParamSpec; 1] = [ParamSpec {
    name: "rounds",
    ty: ParamType::U32,
    min: ROUNDS_MIN as u64,
    max: ROUNDS_MAX as u64,
    required: false,
    default: Some(ROUNDS_DEF as u64),
}];

mod ffi {
    use super::*;

    extern "C" {
        #[link_name = "nextssl__sunmd5__derive"]
        fn derive(
            pw: *const c_void,
            pwlen: usize,
            setting: *const u8,
            out: *mut u8,
            outlen: usize,
        ) -> c_int;
    }

    /// Precondition (checked by callers in this crate): `setting` is a NUL-terminated string built by
    /// `setting_for` (alphabet-checked salt, bounded rounds); `out` is `OUT_BUF` bytes.
    #[allow(unsafe_code)]
    pub(super) fn run(pw: &[u8], setting: &[u8], out: &mut [u8]) -> bool {
        debug_assert!(setting.last() == Some(&0));
        // SAFETY: `pw` is a valid slice read for `pw.len()` bytes (zero length gives a non-null aligned
        // pointer, which the callee accepts for length 0); `setting` is NUL-terminated and read only up to
        // that NUL; `out` is written only within `out.len()`; the callee keeps no pointer after returning.
        let rc = unsafe {
            derive(
                pw.as_ptr().cast(),
                pw.len(),
                setting.as_ptr(),
                out.as_mut_ptr(),
                out.len(),
            )
        };
        rc == 0
    }
}

fn alphabet_ok(c: u8) -> bool {
    ALPHABET.contains(&c)
}

fn check_salt(salt: &[u8]) -> Result<()> {
    Len::range(0, SALT_MAX).check("salt", salt.len())?;
    if !salt.iter().all(|&c| alphabet_ok(c)) {
        return Err(Error::InvalidInput("sunmd5 salt must use ./0-9A-Za-z"));
    }
    Ok(())
}

fn check_password(password: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", password.len())
}

fn check_rounds(rounds: u32) -> Result<()> {
    if (ROUNDS_MIN..=ROUNDS_MAX).contains(&rounds) {
        Ok(())
    } else {
        Err(Error::ParamOutOfRange("rounds"))
    }
}

/// `$md5[,rounds=N]$<salt>$` as a NUL-terminated byte string.
fn setting_for(rounds: u32, salt: &[u8]) -> Vec<u8> {
    let mut s = PREFIX.to_vec();
    if rounds > 0 {
        s.extend_from_slice(format!(",rounds={rounds}").as_bytes());
    }
    s.push(b'$');
    s.extend_from_slice(salt);
    s.push(b'$');
    s.push(0);
    s
}

/// Raw call. Callers have already validated `rounds`, password and `salt`.
fn run(rounds: u32, password: &[u8], salt: &[u8]) -> Result<String> {
    let setting = setting_for(rounds, salt);
    let mut out = Zeroizing::new(vec![0u8; OUT_BUF]);
    if !ffi::run(password, &setting, &mut out) {
        return Err(Error::Backend("sunmd5 failed"));
    }
    let end = out
        .iter()
        .position(|&b| b == 0)
        .ok_or(Error::Backend("sunmd5 output"))?;
    String::from_utf8(out[..end].to_vec()).map_err(|_| Error::Backend("sunmd5 output"))
}

const BAD: Error = Error::InvalidInput("malformed sunmd5 string");

/// Strict parser: `$md5[,rounds=N]$<salt>$$<22 chars>`. Returns the rounds and the salt.
fn parse(s: &str) -> Result<(u32, &[u8])> {
    let b = s.as_bytes();
    if !s.is_ascii() || b.len() > 96 {
        return Err(BAD);
    }
    let body = b.len().checked_sub(HASH_CHARS + 1).ok_or(BAD)?;
    if b[body] != b'$' || !b[body + 1..].iter().all(|&c| alphabet_ok(c)) {
        return Err(BAD);
    }
    let setting = &b[..body];
    let rest = setting.strip_prefix(PREFIX).ok_or(BAD)?;
    let (rounds, rest) = match rest.first() {
        Some(b',') => {
            let r = rest[1..].strip_prefix(b"rounds=").ok_or(BAD)?;
            let n = r.iter().take_while(|c| c.is_ascii_digit()).count();
            if n == 0 || n > 7 || r[0] == b'0' || r.get(n) != Some(&b'$') {
                return Err(BAD);
            }
            let v = r[..n]
                .iter()
                .fold(0u32, |a, &c| a * 10 + u32::from(c - b'0'));
            check_rounds(v).map_err(|_| BAD)?;
            (v, &r[n + 1..])
        }
        Some(b'$') => (0, &rest[1..]),
        _ => return Err(BAD),
    };
    let salt = rest.strip_suffix(b"$").ok_or(BAD)?;
    check_salt(salt).map_err(|_| BAD)?;
    Ok((rounds, salt))
}

struct Impl {
    rounds: u32,
}

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(Len::range(0, SALT_MAX)),
            out: Some(Len::fixed(16)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        check_password(password)?;
        check_salt(salt)?;
        check_rounds(self.rounds)?;
        run(self.rounds, password, salt)
    }

    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        check_password(password)?;
        let (rounds, salt) = parse(phc)?;
        let mine = run(rounds, password, salt)?;
        Ok(ct_eq(mine.as_bytes(), phc.as_bytes()))
    }

    fn derive(&self, _password: &[u8], _salt: &[u8], _out: &mut [u8]) -> Result<()> {
        Err(Error::Unsupported)
    }
}

/// Registry constructor. Parameter: `rounds` (`u32`, rounds added to 4096; default and range in `algo.toml`).
/// Unknown names and out-of-range values are errors.
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let v = params.validate(&SPECS)?;
    let rounds = match v.get("rounds") {
        Some(Value::U32(r)) => *r,
        _ => return Err(Error::ParamType("rounds")),
    };
    check_rounds(rounds)?;
    Ok(Box::new(Impl { rounds }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> Box<dyn PwHash> {
        new(&Params::new().with("rounds", Value::U32(5))).unwrap()
    }

    #[test]
    fn sizes_match_metadata() {
        let s = fast().sizes();
        assert_eq!(s.salt, Some(Len::range(0, SALT_MAX)));
        assert_eq!(s.out, Some(Len::fixed(16)));
    }

    #[test]
    fn round_trip_and_wrong_password() {
        let h = fast();
        let s = h.hash(b"password", b"GUBv0xjJ").unwrap();
        assert!(s.starts_with("$md5,rounds=5$GUBv0xjJ$$"), "{s}");
        assert_eq!(s.len(), "$md5,rounds=5$GUBv0xjJ$$".len() + HASH_CHARS);
        assert!(h.verify(b"password", &s).unwrap());
        assert!(!h.verify(b"passwore", &s).unwrap());
        assert_eq!(s, h.hash(b"password", b"GUBv0xjJ").unwrap());
        let empty = h.hash(b"", b"").unwrap();
        assert!(empty.starts_with("$md5,rounds=5$$$"), "{empty}");
        assert!(h.verify(b"", &empty).unwrap());
        let plain = new(&Params::new().with("rounds", Value::U32(0))).unwrap();
        let p = plain.hash(b"pw", b"abc").unwrap();
        assert!(p.starts_with("$md5$abc$$"), "{p}");
        assert!(plain.verify(b"pw", &p).unwrap());
    }

    #[test]
    fn limits_and_params() {
        let h = fast();
        assert!(h.hash(&vec![b'a'; PW_MAX + 1], b"salt").is_err());
        assert!(h.hash(b"pw", &[b'a'; SALT_MAX + 1]).is_err());
        assert!(h.hash(b"pw", b"bad salt!").is_err());
        assert!(h.hash(b"pw", b"a$b").is_err());
        assert!(matches!(
            new(&Params::new().with("rounds", Value::U32(ROUNDS_MAX + 1)))
                .err()
                .unwrap(),
            Error::ParamOutOfRange(_)
        ));
        assert!(matches!(
            new(&Params::new().with("rounds", Value::U64(5)))
                .err()
                .unwrap(),
            Error::ParamType(_)
        ));
        assert!(matches!(
            new(&Params::new().with("salt", Value::Bytes(vec![0; 16]))).err(),
            Some(Error::ParamUnknown)
        ));
        assert!(h.derive(b"pw", b"salt", &mut [0u8; 16]).is_err());
    }

    #[test]
    fn hostile_strings_are_rejected_before_any_work() {
        let h = fast();
        let ok = h.hash(b"pw", b"salt").unwrap();
        assert!(h.verify(b"pw", &ok).unwrap());
        let hash = &ok[ok.len() - HASH_CHARS..];
        for c in [
            String::new(),
            "$".repeat(5000),
            "$md5".to_string(),
            "$md5$".to_string(),
            format!("$md5,rounds=0$salt$${hash}"),
            format!("$md5,rounds=012$salt$${hash}"),
            format!("$md5,rounds=$salt$${hash}"),
            format!("$md5,rounds=99999999$salt$${hash}"),
            format!("$md5,rounds=4294967296$salt$${hash}"),
            format!("$md5,rounds={}$salt$${hash}", ROUNDS_MAX + 1),
            format!("$md5,round=5$salt$${hash}"),
            format!("$md5;rounds=5$salt$${hash}"),
            format!("$md6,rounds=5$salt$${hash}"),
            format!("$md5,rounds=5$sal t$${hash}"),
            format!("$md5,rounds=5$salt${hash}"),
            format!("$md5,rounds=5$salt$$${hash}"),
            format!("$md5,rounds=5$saltsaltsaltsaltsalt$${hash}"),
            format!("$md5,rounds=5$salt$${hash}x"),
            format!("$md5,rounds=5$salt$${}", &hash[1..]),
            format!("$md5,rounds=5$salt$$ {}", &hash[1..]),
        ] {
            assert!(h.verify(b"pw", &c).is_err(), "must reject: {c:.80}");
        }
        assert!(h.verify(b"pw", "$md5$\u{e9}$\u{e9}").is_err());
        assert!(h.verify(&vec![b'a'; PW_MAX + 1], &ok).is_err());
    }
}
