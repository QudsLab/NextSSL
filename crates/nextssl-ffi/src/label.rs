//! Self-describing digests and the default algorithms of the build's profile. No `unsafe` here.
//!
//! A label is `nxh1:<algorithm id>:<digest, lowercase hex>`, followed by `:<name=value;...>` when the algorithm
//! declares parameters (every value the digest used, defaults included). It names what made the digest, so it can
//! still be checked after the default algorithm of a later version has changed. Format and rules: docs/PROFILES.md.
//! A label is not a signature: whoever can change the data can write a matching label.

use crate::defaults::DEFAULTS;
use crate::ops::{parse_params, Fail, Outs};
use crate::reg::{self, AlgoInfo, Policy};
use nextssl_core::{ct_eq, Error, Kind, Params, Value, Zeroizing};
use std::fmt::Write as _;

/// Format name and version. A changed format gets a new one; `nxh1` keeps its meaning.
const PREFIX: &str = "nxh1";
/// Longest label accepted (the longest digest and parameter a hash declares fit).
const MAX_LABEL: usize = 1 << 19;

/// The profile's default algorithm for `role` (`hash`, `aead`, `kem`, `sign` or `pwhash`).
pub fn default_algorithm(role: &str) -> Result<&'static str, Error> {
    let (_, id) = DEFAULTS
        .iter()
        .find(|(r, _)| *r == role)
        .ok_or(Error::InvalidInput("no default for this role"))?;
    // A one-algorithm module may be built without it: say so, never pick something else.
    reg::lookup(id).map(|a| a.id).ok_or(Error::UnknownAlgorithm)
}

/// The hash algorithm `alg` with its parameters, every default filled in.
fn prepare(
    policy: Policy,
    alg: &str,
    params: Option<&str>,
) -> Result<(&'static AlgoInfo, Params), Error> {
    let info = reg::lookup(alg).ok_or(Error::UnknownAlgorithm)?;
    if info.kind != Kind::Hash {
        return Err(Error::WrongKind);
    }
    if !reg::allowed(info.tier, policy) {
        return Err(Error::TierNotAllowed(info.tier));
    }
    let p = parse_params(info, params)?.validate(info.params)?;
    if p.get("key").is_some() {
        // The label is public text: a secret key must never be written into it.
        return Err(Error::Unsupported);
    }
    Ok((info, p))
}

fn hex(out: &mut String, bytes: &[u8]) {
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

fn params_text(info: &AlgoInfo, p: &Params) -> String {
    let mut s = String::new();
    for spec in info.params {
        let Some(v) = p.get(spec.name) else { continue };
        if !s.is_empty() {
            s.push(';');
        }
        let _ = write!(s, "{}=", spec.name);
        match v {
            Value::U32(n) => {
                let _ = write!(s, "{n}");
            }
            Value::U64(n) => {
                let _ = write!(s, "{n}");
            }
            Value::Str(t) => s.push_str(t),
            Value::Bytes(b) => hex(&mut s, b),
        }
    }
    s
}

/// Hashes `data` and returns the label. `alg` None or empty: the profile's default hash.
pub fn hash_label(
    policy: Policy,
    alg: Option<&str>,
    params: Option<&str>,
    data: &[u8],
) -> Result<Outs, Fail> {
    let alg = match alg.filter(|a| !a.is_empty()) {
        Some(a) => a,
        None => default_algorithm("hash")?,
    };
    let (info, p) = prepare(policy, alg, params)?;
    let digest = reg::hash_in(reg::all(), policy, info.id, &p, data)?;
    let mut s = format!("{PREFIX}:{}:", info.id);
    hex(&mut s, &digest);
    let t = params_text(info, &p);
    if !t.is_empty() {
        s.push(':');
        s.push_str(&t);
    }
    Ok(vec![Zeroizing::new(s.into_bytes())])
}

/// Checks `data` against a label. Ok(true): it matches and was made with today's default hash; Ok(false): it
/// matches and names another algorithm. A digest that does not match is `AuthenticationFailed`.
pub fn hash_label_verify(policy: Policy, label: &[u8], data: &[u8]) -> Result<bool, Fail> {
    const BAD: Error = Error::InvalidInput("not a nxh1 label");
    if label.len() > MAX_LABEL {
        return Err(BAD.into());
    }
    let text = core::str::from_utf8(label).map_err(|_| BAD)?;
    let mut it = text.splitn(4, ':');
    let (Some(PREFIX), Some(alg), Some(want)) = (it.next(), it.next(), it.next()) else {
        return Err(BAD.into());
    };
    let params = it.next();
    if params == Some("") {
        return Err(BAD.into());
    }
    let (info, p) = prepare(policy, alg, params)?;
    if !want.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(BAD.into());
    }
    let digest = reg::hash_in(reg::all(), policy, info.id, &p, data)?;
    // A shortened digest is a malformed label, never a weaker match.
    if want.len() != digest.len() * 2 {
        return Err(BAD.into());
    }
    let mut got = String::with_capacity(want.len());
    hex(&mut got, &digest);
    if !ct_eq(got.as_bytes(), want.as_bytes()) {
        return Err(Error::AuthenticationFailed.into());
    }
    Ok(default_algorithm("hash") == Ok(info.id))
}
