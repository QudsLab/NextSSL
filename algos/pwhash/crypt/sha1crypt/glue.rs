//! Adapter: `pwhash` crate (NetBSD HMAC-SHA1 crypt, `$sha1$`) -> nextssl `PwHash`.
//!
//! String form `$sha1$<rounds>$<salt>$<28 chars>` (rounds canonical decimal, salt and hash in
//! the crypt Base64 alphabet `./0-9A-Za-z`). Salt 0..=64 characters (the crate silently
//! truncates a longer salt; here it is an error). Param `rounds` 1..=1048575 (default 24680,
//! the NetBSD default; the algorithm allows up to 2^32-1, capped so a hostile string cannot
//! demand unbounded work). Password 0..=1024 bytes. `derive` is not offered.

use nextssl_core::{ct_eq, Error, Len, Params, PwHash, Result, Sizes};

const ROUNDS_MAX: u64 = (1 << 20) - 1;
const ROUNDS_DEFAULT: u64 = 24680;
const SALT_MAX: usize = 64;
const PW_MAX: usize = 1024;
const HASH_CHARS: usize = 28;
const PREFIX: &str = "$sha1$";

fn alphabet_ok(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'.' || c == b'/'
}

fn check_salt(salt: &[u8]) -> Result<()> {
    Len::range(0, SALT_MAX).check("salt", salt.len())?;
    if !salt.iter().all(|&c| alphabet_ok(c)) {
        return Err(Error::InvalidInput("sha1-crypt salt must use ./0-9A-Za-z"));
    }
    Ok(())
}

fn check_password(password: &[u8]) -> Result<()> {
    Len::range(0, PW_MAX).check("password", password.len())
}

fn run(rounds: u32, password: &[u8], salt: &[u8]) -> Result<String> {
    let salt = core::str::from_utf8(salt).map_err(|_| Error::InvalidInput("salt"))?;
    let setup = pwhash::HashSetup {
        salt: Some(salt),
        rounds: Some(rounds),
    };
    pwhash::sha1_crypt::hash_with(setup, password).map_err(|_| Error::Backend("sha1-crypt"))
}

/// Digest bits of the last 4-character group (crypt base64, low 6 bits first): bytes 18 and 19, without the
/// undefined third byte.
fn last_group_digest_bits(g: &str) -> Result<u32> {
    const A: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut w: u32 = 0;
    for (i, c) in g.bytes().enumerate() {
        let v = A
            .iter()
            .position(|&a| a == c)
            .ok_or(Error::InvalidInput("malformed sha1-crypt string"))?;
        w |= (v as u32) << (6 * i);
    }
    Ok(w & 0x00ff_ff00)
}

struct Impl {
    rounds: u32,
}

impl PwHash for Impl {
    fn sizes(&self) -> Sizes {
        Sizes {
            salt: Some(Len::range(0, SALT_MAX)),
            out: Some(Len::fixed(20)),
            ..Sizes::NONE
        }
    }

    fn hash(&self, password: &[u8], salt: &[u8]) -> Result<String> {
        check_password(password)?;
        check_salt(salt)?;
        run(self.rounds, password, salt)
    }

    fn verify(&self, password: &[u8], phc: &str) -> Result<bool> {
        const BAD: Error = Error::InvalidInput("malformed sha1-crypt string");
        check_password(password)?;
        if !phc.is_ascii() || phc.len() > PREFIX.len() + 10 + 1 + SALT_MAX + 1 + HASH_CHARS {
            return Err(BAD);
        }
        let rest = phc.strip_prefix(PREFIX).ok_or(BAD)?;
        let (rounds, rest) = rest.split_once('$').ok_or(BAD)?;
        let nb = rounds.as_bytes();
        if nb.is_empty()
            || nb.len() > 10
            || !nb.iter().all(u8::is_ascii_digit)
            || (nb.len() > 1 && nb[0] == b'0')
        {
            return Err(BAD);
        }
        let rounds: u64 = rounds.parse().map_err(|_| BAD)?;
        if rounds == 0 || rounds > ROUNDS_MAX {
            return Err(Error::ParamOutOfRange("rounds"));
        }
        let (salt, hash) = rest.split_once('$').ok_or(BAD)?;
        check_salt(salt.as_bytes()).map_err(|_| BAD)?;
        if hash.len() != HASH_CHARS || !hash.bytes().all(alphabet_ok) {
            return Err(BAD);
        }
        let mine = run(rounds as u32, password, salt.as_bytes())?;
        // The last character group encodes digest bytes 18 and 19 plus one byte NetBSD reads past the end of its
        // 20-byte buffer (hmac_buf[20]), so real hashes carry 0 or byte 0 there (john-tests.json has both). The
        // digest itself is compared in full; only those 8 undefined bits are left out.
        let n = phc.len();
        if mine.len() != n {
            return Ok(false);
        }
        let head = ct_eq(&mine.as_bytes()[..n - 4], &phc.as_bytes()[..n - 4]);
        let tail =
            last_group_digest_bits(&mine[n - 4..])? == last_group_digest_bits(&phc[n - 4..])?;
        Ok(head & tail)
    }

    fn derive(&self, _password: &[u8], _salt: &[u8], _out: &mut [u8]) -> Result<()> {
        Err(Error::Unsupported)
    }
}

/// Registry constructor. Param `rounds` (1..=1048575, default 24680).
pub fn new(params: &Params) -> Result<Box<dyn PwHash>> {
    let rounds = params.opt_u64("rounds")?.unwrap_or(ROUNDS_DEFAULT);
    if rounds == 0 || rounds > ROUNDS_MAX {
        return Err(Error::ParamOutOfRange("rounds"));
    }
    Ok(Box::new(Impl {
        rounds: rounds as u32,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as J;
    use std::path::PathBuf;

    fn load(name: &str) -> J {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("kat")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    #[test]
    fn all_kat_files() {
        let mut n = 0;
        for file in ["john-tests.json"] {
            let doc = load(file);
            assert_eq!(doc["algorithm"], "sha1crypt");
            for v in doc["vectors"].as_array().unwrap() {
                let id = v["id"].as_str().unwrap();
                let hash = v["hash"].as_str().unwrap();
                let pw = v["password"].as_str().unwrap().as_bytes();
                let h = new(&Params::new()).unwrap();
                assert!(h.verify(pw, hash).unwrap(), "verify {file}/{id}");
                assert!(
                    !h.verify(b"wrong password", hash).unwrap(),
                    "wrong pw {file}/{id}"
                );
                let mut parts = hash[PREFIX.len()..].split('$');
                let rounds: u64 = parts.next().unwrap().parse().unwrap();
                let salt = parts.next().unwrap().as_bytes();
                let hh =
                    new(&Params::new().with("rounds", nextssl_core::Value::U64(rounds))).unwrap();
                // Same string except the undefined byte of the last group (see `verify`).
                let mine = hh.hash(pw, salt).unwrap();
                let n4 = hash.len() - 4;
                assert_eq!(mine.len(), hash.len(), "hash {file}/{id}");
                assert_eq!(&mine[..n4], &hash[..n4], "hash {file}/{id}");
                assert_eq!(
                    last_group_digest_bits(&mine[n4..]).unwrap(),
                    last_group_digest_bits(&hash[n4..]).unwrap(),
                    "hash {file}/{id}"
                );
                n += 1;
            }
        }
        assert!(n >= 5, "too few KATs ran: {n}");
    }

    #[test]
    fn rejects_malformed_strings_and_bad_inputs() {
        let h = new(&Params::new()).unwrap();
        for bad in [
            "",
            "$",
            "$2$abc$def",
            "$sha1$",
            "$sha1$0$abcdefgh$HhYMDdaEHiK3eMIzTldOFPnw.s2Q",
            "$sha1$020000$75552156$HhYMDdaEHiK3eMIzTldOFPnw.s2Q",
            "$sha1$20000$75552156$short",
            "$sha1$20000$7555@156$HhYMDdaEHiK3eMIzTldOFPnw.s2Q",
        ] {
            assert!(h.verify(b"x", bad).is_err(), "accepted {bad:?}");
        }
        assert!(h.hash(b"pw", b"bad salt!").is_err());
        // No silent salt truncation.
        assert!(h.hash(b"pw", &[b'a'; SALT_MAX + 1]).is_err());
        assert!(h.hash(&vec![b'a'; 2000], b"saltsalt").is_err());
        assert!(
            h.derive(b"pw", b"saltsalt", &mut [0u8; 20]).is_err(),
            "derive must be Unsupported"
        );
        assert!(new(&Params::new().with("rounds", nextssl_core::Value::U64(0))).is_err());
    }
}
