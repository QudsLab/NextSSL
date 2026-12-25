//! `cargo xtask gen [--check | --only FILE]`: algos/**/algo.toml -> registry tables, docs/algo.generated.json
//! and the C header. Output is deterministic (algorithms sorted by id).
//! `cargo xtask check-symbols`: symbol-prefix rules (see symbols.rs).
//! `cargo xtask build-link [--check]`: one shared native link dir for all C build.rs (buildlink.rs).
//! `cargo xtask new ...`: scaffold an algorithm folder (see scaffold.rs).

mod buildlink;
mod composegen;
mod rootgen;
mod scaffold;
mod symbols;
mod targets;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use nextssl_core::Kind;

const TIERS: &[&str] = &[
    "safe",
    "standard",
    "legacy",
    "broken",
    "research",
    "candidate",
];
const STATUSES: &[&str] = &["importing", "active", "deprecated", "revoked"];

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct Upstream {
    /// Rust crate upstream.
    #[serde(rename = "crate", default, skip_serializing_if = "Option::is_none")]
    krate: Option<String>,
    /// Exact pin, e.g. "=1.2.3".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    /// Source repository upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commit: Option<String>,
    /// Non-git source (an official tarball/zip/single file): download URL, pinned by `sha256`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    /// 64 hex digits, sha256 of the file at `url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    license: String,
    /// Files copied verbatim into upstream/.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    files: Vec<String>,
}

/// `default` of a parameter: a number for `u32`/`u64`, one of `values` for `enum`.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(untagged)]
enum ParamDefault {
    Num(u64),
    Text(String),
}

/// One `[params.<name>]` table. Types: `u32`, `u64`, `bytes`, `str` (these need `max`), and
/// `enum` (closed string set `values`, optional `default` that must be one of them).
/// A `required` param has no default; it must be a `str` or `bytes` (hex) with a `test_value` so generic
/// tests can instantiate the algorithm.
#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct Param {
    #[serde(rename = "type")]
    ty: String,
    #[serde(default)]
    min: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max: Option<u64>,
    #[serde(default)]
    required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default: Option<ParamDefault>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    test_value: Option<String>,
}

/// One `[sizes]` entry: a fixed byte count (`key = 32`) or a range (`key = { min = 16, max = 32 }`).
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(untagged)]
enum LenToml {
    Fixed(u64),
    Range { min: u64, max: u64 },
}

impl LenToml {
    fn bounds(self) -> (u64, u64) {
        match self {
            LenToml::Fixed(n) => (n, n),
            LenToml::Range { min, max } => (min, max),
        }
    }

    fn rust(self) -> String {
        match self {
            LenToml::Fixed(n) => format!("Len::fixed({n})"),
            LenToml::Range { min, max } => format!("Len::range({min}, {max})"),
        }
    }
}

macro_rules! sizes_toml {
    ($($f:ident),*) => {
        /// `[sizes]` table; field meanings are documented on `nextssl_core::Sizes`.
        #[derive(Debug, Deserialize, Serialize, Clone, Default)]
        #[serde(deny_unknown_fields)]
        struct SizesToml {
            $(#[serde(default, skip_serializing_if = "Option::is_none")] $f: Option<LenToml>,)*
        }

        impl SizesToml {
            fn is_empty(&self) -> bool {
                true $(&& self.$f.is_none())*
            }

            fn fields(&self) -> Vec<(&'static str, Option<LenToml>)> {
                vec![$((stringify!($f), self.$f)),*]
            }
        }
    };
}
sizes_toml!(key, nonce, tag, block, out, salt, pk, sk, ct, ss, sig, seed, coins, ctx, info);

impl SizesToml {
    /// The same sizes as `nextssl_core::Sizes`, so the required-fields rule has one source.
    fn to_core(&self) -> Res<nextssl_core::Sizes> {
        let mut s = nextssl_core::Sizes::NONE;
        for (name, v) in self.fields() {
            let Some(v) = v else { continue };
            let (min, max) = v.bounds();
            if min > max {
                return Err(format!("sizes.{name}: min > max"));
            }
            if max > u64::from(u32::MAX) {
                return Err(format!("sizes.{name}: max exceeds u32"));
            }
            let l = nextssl_core::Len::range(min as usize, max as usize);
            match name {
                "key" => s.key = Some(l),
                "nonce" => s.nonce = Some(l),
                "tag" => s.tag = Some(l),
                "block" => s.block = Some(l),
                "out" => s.out = Some(l),
                "salt" => s.salt = Some(l),
                "pk" => s.pk = Some(l),
                "sk" => s.sk = Some(l),
                "ct" => s.ct = Some(l),
                "ss" => s.ss = Some(l),
                "sig" => s.sig = Some(l),
                "seed" => s.seed = Some(l),
                "coins" => s.coins = Some(l),
                "ctx" => s.ctx = Some(l),
                _ => s.info = Some(l),
            }
        }
        Ok(s)
    }

    fn rust(&self) -> String {
        let parts: Vec<String> = self
            .fields()
            .into_iter()
            .filter_map(|(n, v)| v.map(|v| format!("{n}: Some({})", v.rust())))
            .collect();
        if parts.is_empty() {
            "Sizes::NONE".into()
        } else {
            format!("Sizes {{ {}, ..Sizes::NONE }}", parts.join(", "))
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct Kat {
    files: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct Algo {
    id: String,
    kind: String,
    category: String,
    family: String,
    #[serde(default)]
    aliases: Vec<String>,
    tier: String,
    status: String,
    #[serde(default)]
    standards: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cose_alg: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    oid: String,
    #[serde(default)]
    fips: bool,
    /// GPL/LGPL/AGPL upstream: only reachable with the `copyleft` cargo feature.
    #[serde(default)]
    copyleft: bool,
    /// Heavy upstream (big dependency tree): the algorithm is an optional dependency of the
    /// registry, enabled by the cargo feature of this name (shared by siblings that use the same
    /// upstream). The default build stays small.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    feature: Option<String>,
    /// Targets the upstream C cannot be built for (`msvc`, `wasm32`): the algorithm crate
    /// compiles to an empty crate there and the registry entry is absent. Never silent:
    /// `exclude_reason` is required and is published in algo.json.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    exclude_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exclude_reason: Option<String>,
    #[serde(default, skip_serializing_if = "SizesToml::is_empty")]
    sizes: SizesToml,
    /// Composition engine, kind `hash`: crate path of the RustCrypto `Digest` type behind this
    /// algorithm (`"sha2::Sha256"`). The slot name is the algorithm id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    /// Like `digest` for a family id with several fixed-output variants: slot name -> type path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    digests: BTreeMap<String, String>,
    /// Composition engine, kind `blockcipher`: crate path of the RustCrypto block cipher type
    /// (`"aes::Aes256"`). The slot name is the algorithm id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cipher: Option<String>,
    /// Exact pin of the crate that provides the `digest` / `cipher` type when it must differ from
    /// `upstream.version` (sha3 0.12 has no block-level core, so HMAC needs 0.11.x).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    slot_version: Option<String>,
    upstream: Upstream,
    /// `smoke = "skip"` (kinds `zk`, `he`, `threshold` only): the generic registry round trip is
    /// not run because setup is too heavy. `smoke_reason` is then required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    smoke: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    smoke_reason: Option<String>,
    #[serde(default)]
    params: BTreeMap<String, Param>,
    kat: Kat,
    /// Filled in by the loader: `category/family/id`.
    #[serde(skip_deserializing, default)]
    dir: String,
    /// Filled in by the loader from tools/source_tags.tsv: where the code comes from.
    #[serde(skip_deserializing, default)]
    source: Source,
}

/// Provenance tag of an algorithm (tools/source_tags.tsv), derived from `upstream`; never written by hand.
#[derive(Debug, Serialize, Clone, Default)]
struct Source {
    tag: String,
    label: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    flags: Vec<String>,
}

const SOURCE_TAGS: &str = include_str!("../../tools/source_tags.tsv");

/// (match key, flags) of an upstream: `crate`, `repo:<owner>` or `url:<host>` (see source_tags.tsv).
fn source_key(up: &Upstream) -> (String, Vec<String>) {
    fn host(u: &str) -> &str {
        let rest = u.split_once("://").map_or(u, |(_, r)| r);
        let h = rest.split('/').next().unwrap_or("");
        h.strip_prefix("www.").unwrap_or(h)
    }
    if up.krate.is_some() {
        return ("crate".into(), vec![]);
    }
    if let Some(r) = &up.repo {
        let path = r.split_once("://").map_or(r.as_str(), |(_, p)| p);
        let owner = path.split('/').nth(1).unwrap_or("");
        return (format!("repo:{owner}"), vec![]);
    }
    let u = up.url.as_deref().unwrap_or("");
    if host(u) == "web.archive.org" {
        // https://web.archive.org/web/<time>/<original URL>
        let orig = u.splitn(6, '/').nth(5).unwrap_or("");
        return (format!("url:{}", host(orig)), vec!["web-archive".into()]);
    }
    (format!("url:{}", host(u)), vec![])
}

fn source_of(up: &Upstream, dir: &Path) -> Res<Source> {
    let (key, mut flags) = source_key(up);
    let find = |key: &str| {
        SOURCE_TAGS
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| l.split('\t').collect::<Vec<_>>())
            .find(|c| c.len() == 3 && c[0] == key)
    };
    // A rule for one repository (`repo:<owner>/<name>`) wins over the rule of its owner.
    let name = (up.repo.as_deref())
        .and_then(|r| r.trim_end_matches('/').rsplit('/').next())
        .unwrap_or("");
    let rule = find(&format!("{key}/{name}"))
        .or_else(|| find(&key))
        .ok_or_else(|| format!("no source tag for `{key}`: add a rule to tools/source_tags.tsv"))?;
    if dir.join("upstream").join("port").is_dir() {
        flags.push("port".into());
    }
    Ok(Source {
        tag: rule[1].into(),
        label: rule[2].into(),
        flags,
    })
}

type Res<T> = Result<T, String>;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn find_algo_tomls(dir: &Path, out: &mut Vec<PathBuf>) -> Res<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            find_algo_tomls(&p, out)?;
        } else if p.file_name().is_some_and(|n| n == "algo.toml") {
            out.push(p);
        }
    }
    Ok(())
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
}

fn validate(a: &Algo, dir: &Path) -> Res<()> {
    let id = &a.id;
    let ctx = |m: &str| format!("{id}: {m}");
    if !is_ident(id) {
        return Err(ctx("id must match [a-z0-9][a-z0-9-]*"));
    }
    let Some(kind) = Kind::parse(&a.kind) else {
        let known: Vec<&str> = Kind::ALL.iter().map(|k| k.as_str()).collect();
        return Err(ctx(&format!("unknown kind {} (known: {known:?})", a.kind)));
    };
    composegen::validate_slots(a, kind)?;
    let sizes = a.sizes.to_core().map_err(|e| ctx(&e))?;
    if let Some(missing) = sizes.missing_for(kind) {
        return Err(ctx(&format!(
            "kind {} requires [sizes] {missing} (required: {:?})",
            a.kind,
            kind.required_sizes()
        )));
    }
    if let Some(f) = &a.feature {
        if !is_ident(f)
            || matches!(
                f.as_str(),
                "copyleft" | "default" | "compose-all" | "testing" | "all-heavy"
            )
        {
            return Err(ctx(
                "feature must be a lowercase cargo feature name, not a reserved one",
            ));
        }
    }
    for t in &a.exclude_targets {
        if target_cfg(t).is_none() {
            return Err(ctx(&format!(
                "exclude_targets: unknown target {t:?} (known: msvc, wasm32)"
            )));
        }
    }
    if a.exclude_targets.is_empty()
        != a.exclude_reason
            .as_deref()
            .map_or(true, |r| r.trim().is_empty())
    {
        return Err(ctx(
            "exclude_targets and a non-empty exclude_reason go together",
        ));
    }
    match (a.smoke.as_deref(), a.smoke_reason.as_deref()) {
        (None, None) => {}
        (Some("skip"), Some(r)) if !r.trim().is_empty() => {
            if !matches!(kind, Kind::Zk | Kind::He | Kind::Threshold) {
                return Err(ctx(
                    "smoke = \"skip\" is allowed only for zk, he and threshold",
                ));
            }
        }
        _ => {
            return Err(ctx(
                "smoke must be \"skip\" together with a non-empty smoke_reason",
            ))
        }
    }
    if !a.oid.is_empty()
        && !a
            .oid
            .split('.')
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(ctx("oid must be dotted decimal"));
    }
    if a.upstream.license.contains("GPL") && !a.upstream.license.contains(" OR ") && !a.copyleft {
        return Err(ctx("GPL-family license requires copyleft = true"));
    }
    if !TIERS.contains(&a.tier.as_str()) {
        return Err(ctx(&format!("unknown tier {}", a.tier)));
    }
    if !STATUSES.contains(&a.status.as_str()) {
        return Err(ctx(&format!("unknown status {}", a.status)));
    }
    if a.dir != format!("{}/{}/{}", a.category, a.family, a.id) {
        return Err(ctx(&format!(
            "folder algos/{} must equal category/family/id",
            a.dir
        )));
    }
    for al in &a.aliases {
        if al.is_empty() || al.contains(char::is_whitespace) {
            return Err(ctx("bad alias"));
        }
    }
    // upstream: exactly one of crate or repo
    let u = &a.upstream;
    if u.license.trim().is_empty() {
        return Err(ctx("upstream.license is required"));
    }
    if u.url.is_some() != u.sha256.is_some() {
        return Err(ctx("upstream.url and upstream.sha256 go together"));
    }
    if u.url.is_some() && (u.repo.is_some() || u.commit.is_some() || u.krate.is_some()) {
        return Err(ctx(
            "upstream.url+sha256 replaces repo+commit (and crate); give only one pin form",
        ));
    }
    let git_or_url = u.repo.clone().or_else(|| u.url.clone());
    match (&u.krate, &git_or_url) {
        (Some(c), None) => {
            let v = u.version.as_deref().unwrap_or("");
            if !v.starts_with('=') || v.len() < 2 {
                return Err(ctx("upstream.version must be an exact pin like =1.2.3"));
            }
            let cargo: toml::Table = std::fs::read_to_string(dir.join("Cargo.toml"))
                .map_err(|e| ctx(&format!("Cargo.toml: {e}")))?
                .parse()
                .map_err(|e| ctx(&format!("Cargo.toml: {e}")))?;
            // The dependency may be renamed (`rsa09 = { package = "rsa", version = ".." }`) to keep
            // two incompatible releases of one crate apart; the pin is checked on the package.
            // A crate that covers only some targets sits in a `[target.'cfg(..)'.dependencies]` table.
            let targets = cargo.get("target").and_then(|t| t.as_table());
            let dep = std::iter::once(cargo.get("dependencies"))
                .chain(
                    targets
                        .into_iter()
                        .flat_map(|t| t.values().map(|v| v.get("dependencies"))),
                )
                .filter_map(|d| d.and_then(|d| d.as_table()))
                .find_map(|d| {
                    d.get(c.as_str()).or_else(|| {
                        d.values()
                            .find(|v| v.get("package").and_then(|p| p.as_str()) == Some(c.as_str()))
                    })
                })
                .ok_or_else(|| ctx(&format!("Cargo.toml does not depend on {c}")))?;
            let ver = match dep {
                toml::Value::String(s) => Some(s.as_str()),
                toml::Value::Table(t) => t.get("version").and_then(|v| v.as_str()),
                _ => None,
            };
            if ver != Some(v) {
                return Err(ctx(&format!(
                    "Cargo.toml pins {c} to {ver:?} but algo.toml says {v}"
                )));
            }
        }
        (None, Some(_)) => {
            if let Some(url) = &u.url {
                if !(url.starts_with("https://") || url.starts_with("http://")) {
                    return Err(ctx("upstream.url must be an http(s) URL"));
                }
                let h = u.sha256.as_deref().unwrap_or("");
                if h.len() != 64 || !h.chars().all(|x| x.is_ascii_hexdigit()) {
                    return Err(ctx("upstream.sha256 must be 64 hex digits"));
                }
            } else {
                let c = u.commit.as_deref().unwrap_or("");
                if c.len() != 40 || !c.chars().all(|x| x.is_ascii_hexdigit()) {
                    return Err(ctx("upstream.commit must be a full 40-hex sha"));
                }
            }
            if u.files.is_empty() {
                return Err(ctx("upstream.files must list the verbatim files"));
            }
            for f in &u.files {
                // A file is listed either flat (`upstream/<basename>`) or by its relative path
                // inside `upstream/` (upstream trees keep their layout, e.g. PQClean's `common/`).
                let base = Path::new(f).file_name().unwrap().to_owned();
                if !dir.join("upstream").join(f).is_file()
                    && !dir.join("upstream").join(&base).is_file()
                {
                    return Err(ctx(&format!("upstream/{} missing", base.to_string_lossy())));
                }
            }
            if !dir.join("upstream/COPYING").is_file()
                && !dir.join("upstream/LICENSE").is_file()
                && !dir.join("upstream/LICENSE.txt").is_file()
            {
                return Err(ctx("upstream license file missing"));
            }
            if !dir.join("build.rs").is_file() {
                return Err(ctx("C upstream requires build.rs"));
            }
        }
        _ => {
            return Err(ctx(
                "upstream needs exactly one of `crate`, `repo`+`commit`, or `url`+`sha256`",
            ))
        }
    }
    // package name
    let cargo: toml::Table = std::fs::read_to_string(dir.join("Cargo.toml"))
        .map_err(|e| ctx(&format!("Cargo.toml: {e}")))?
        .parse()
        .map_err(|e| ctx(&format!("Cargo.toml: {e}")))?;
    let name = cargo
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str());
    if name != Some(format!("nextssl-algo-{id}").as_str()) {
        return Err(ctx(&format!("package name must be nextssl-algo-{id}")));
    }
    if !dir.join("glue.rs").is_file() {
        return Err(ctx("glue.rs missing"));
    }
    if a.kat.files.is_empty() {
        return Err(ctx("at least one KAT file is required"));
    }
    for f in &a.kat.files {
        if !dir.join(f).is_file() {
            return Err(ctx(&format!("KAT file {f} missing")));
        }
    }
    for (n, p) in &a.params {
        validate_param(n, p).map_err(|m| ctx(&format!("param {n}: {m}")))?;
    }
    Ok(())
}

fn validate_param(name: &str, p: &Param) -> Res<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err("name must match [a-z0-9_]+".into());
    }
    if !matches!(p.ty.as_str(), "u32" | "u64" | "bytes" | "str" | "enum") {
        return Err("type must be u32|u64|bytes|str|enum".into());
    }
    if p.required && p.default.is_some() {
        return Err("required and default are exclusive".into());
    }
    let text = matches!(p.ty.as_str(), "str" | "bytes");
    if p.test_value.is_some() && !(text && p.required) {
        return Err("test_value is only for required str and bytes params".into());
    }
    if p.required && !(text && p.test_value.is_some()) {
        return Err("a required param must be type str or bytes with a test_value".into());
    }
    if p.ty == "enum" {
        if p.max.is_some() || p.min != 0 {
            return Err("enum takes no min/max".into());
        }
        if p.values.is_empty() {
            return Err("enum needs a non-empty `values` list".into());
        }
        let mut seen = BTreeSet::new();
        for v in &p.values {
            if v.is_empty() || v.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(format!("bad enum value {v:?}"));
            }
            if !seen.insert(v) {
                return Err(format!("duplicate enum value {v:?}"));
            }
        }
        match &p.default {
            None => {}
            Some(ParamDefault::Text(d)) if p.values.contains(d) => {}
            Some(_) => return Err("enum default must be one of `values`".into()),
        }
        return Ok(());
    }
    if !p.values.is_empty() {
        return Err("`values` is only for enum params".into());
    }
    let Some(max) = p.max else {
        return Err("max is required".into());
    };
    if p.min > max {
        return Err("min > max".into());
    }
    match (&p.default, p.ty.as_str()) {
        (None, _) => {}
        (Some(ParamDefault::Num(d)), "u32" | "u64") => {
            if *d < p.min || *d > max {
                return Err("default outside min..=max".into());
            }
        }
        (Some(_), "u32" | "u64") => return Err("numeric default must be a number".into()),
        (Some(_), _) => return Err("default only for numeric and enum params".into()),
    }
    if p.ty == "u32" && max > u64::from(u32::MAX) {
        return Err("max exceeds u32".into());
    }
    if let Some(tv) = &p.test_value {
        let hex = p.ty == "bytes";
        if hex && (tv.len() % 2 != 0 || !tv.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err("test_value of a bytes param must be hex".into());
        }
        let len = (tv.len() / if hex { 2 } else { 1 }) as u64;
        if len < p.min || len > max {
            return Err("test_value length outside min..=max".into());
        }
    }
    Ok(())
}

/// Whether calls of `a` can reach C/C++ code: its upstream is a git repo or a pinned url (a `crate` is pure Rust), or
/// it is composed of another algorithm crate for which that holds.
fn c_backed(a: &Algo, algos: &[Algo]) -> bool {
    if a.upstream.repo.is_some() || a.upstream.url.is_some() {
        return true;
    }
    let manifest = root().join("algos").join(&a.dir).join("Cargo.toml");
    let text = std::fs::read_to_string(manifest).unwrap_or_default();
    let deps = text.split("[dependencies]").nth(1).unwrap_or_default();
    deps.lines()
        .take_while(|l| !l.starts_with('['))
        .filter_map(|l| {
            l.strip_prefix("nextssl-algo-")?
                .split([' ', '.', '='])
                .next()
        })
        .filter_map(|id| algos.iter().find(|x| x.id == id))
        .any(|x| c_backed(x, algos))
}

fn load() -> Res<Vec<Algo>> {
    let algos_dir = root().join("algos");
    let mut files = Vec::new();
    find_algo_tomls(&algos_dir, &mut files)?;
    let mut algos = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        let mut a: Algo = toml::from_str(&text).map_err(|e| format!("{}: {e}", f.display()))?;
        let dir = f.parent().unwrap();
        a.dir = dir
            .strip_prefix(&algos_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        validate(&a, dir).map_err(|e| format!("{}: {e}", f.display()))?;
        a.source = source_of(&a.upstream, dir).map_err(|e| format!("{}: {e}", f.display()))?;
        algos.push(a);
    }
    algos.sort_by(|x, y| x.id.cmp(&y.id));
    let mut seen = BTreeSet::new();
    for a in &algos {
        for n in std::iter::once(&a.id).chain(a.aliases.iter()) {
            if !seen.insert(n.clone()) {
                return Err(format!("duplicate id/alias {n}"));
            }
        }
    }
    let mut cose = BTreeMap::new();
    for a in &algos {
        if let Some(c) = a.cose_alg {
            if let Some(prev) = cose.insert(c, a.id.clone()) {
                return Err(format!("cose_alg {c} used by both {prev} and {}", a.id));
            }
        }
    }
    Ok(algos)
}

fn crate_name(id: &str) -> String {
    format!("nextssl-algo-{id}")
}

fn lib_ident(id: &str) -> String {
    format!("nextssl_algo_{}", id.replace('-', "_"))
}

/// Rust identifier of an enum variant (`Tier::Safe`, `Kind::PwHash`) from its toml string.
fn variant(kind_or_enum: &str, s: &str) -> String {
    match kind_or_enum {
        "kind" => format!("{:?}", Kind::parse(s).expect("validated kind")),
        _ => {
            let mut c = s.chars();
            c.next().unwrap().to_uppercase().collect::<String>() + c.as_str()
        }
    }
}

fn rust_str_list(v: &[String]) -> String {
    let items: Vec<String> = v.iter().map(|s| format!("{s:?}")).collect();
    format!("&[{}]", items.join(", "))
}

/// Suffixes of fast-variant crates (`<id><suffix>`: the same algorithm, encodings and KATs as `<id>`, a
/// differential test against it). Same list as tools/profile_check.py and tools/bench/gen.py.
const FAST_SUFFIXES: &[&str] = &[
    "-libcrux",
    "-aegisc",
    "-ring",
    "-ossl",
    "-asm",
    "-sodium",
    "-s2n",
    "-native",
    "-linux",
    "-avx2",
    "-graviola",
];

/// Core id -> faster crate of the same algorithm, for the safe API. Every `<id><suffix>` crate counts when
/// `<id>` is in `algos`, the two are of the same kind and the faster crate's evidence in docs/evidence.json
/// is "kat". An id with two such crates needs `[impl]` in a profile (profiles/*.toml) to pick one; `[impl]`
/// also overrides the automatic choice. Two profiles naming different crates for one id is an error.
fn fast_impl(algos: &[Algo]) -> Res<Vec<(String, String)>> {
    let r = root();
    let ev: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(r.join("docs/evidence.json"))
            .map_err(|e| format!("docs/evidence.json: {e}"))?,
    )
    .map_err(|e| format!("docs/evidence.json: {e}"))?;
    let ev = ev.get("algorithms").unwrap_or(&ev);
    let kind: BTreeMap<&str, &str> = algos
        .iter()
        .map(|a| (a.id.as_str(), a.kind.as_str()))
        .collect();
    let is_kat = |id: &str| {
        ev.get(id)
            .and_then(|e| e.get("evidence"))
            .and_then(|e| e.as_str())
            == Some("kat")
    };
    let mut auto: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for a in algos {
        for suf in FAST_SUFFIXES {
            if let Some(base) = a.id.strip_suffix(suf) {
                if kind.get(base) == Some(&a.kind.as_str()) && is_kat(&a.id) {
                    auto.entry(base.to_string()).or_default().push(a.id.clone());
                }
            }
        }
    }
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    let mut picked: BTreeSet<String> = BTreeSet::new();
    let mut files: Vec<PathBuf> = std::fs::read_dir(r.join("profiles"))
        .map_err(|e| format!("profiles/: {e}"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    files.sort();
    for f in files {
        let t: toml::Table = std::fs::read_to_string(&f)
            .map_err(|e| format!("{}: {e}", f.display()))?
            .parse()
            .map_err(|e| format!("{}: {e}", f.display()))?;
        let Some(imp) = t.get("impl").and_then(|v| v.as_table()) else {
            continue;
        };
        for (id, v) in imp {
            let fast = v
                .as_str()
                .ok_or_else(|| format!("{}: impl {id} is not a string", f.display()))?;
            if let Some(prev) = map.get(id) {
                if prev != fast {
                    return Err(format!("profiles: impl {id} -> {prev} and {fast}"));
                }
                continue;
            }
            picked.insert(id.clone());
            if is_kat(fast)
                && kind.contains_key(id.as_str())
                && kind.get(id.as_str()) == kind.get(fast)
            {
                map.insert(id.clone(), fast.to_string());
            }
        }
    }
    for (id, v) in auto {
        if picked.contains(&id) {
            continue;
        }
        if v.len() > 1 {
            return Err(format!(
                "{id} has several fast crates {v:?}: pick one with [impl] in a profile"
            ));
        }
        map.insert(id, v[0].clone());
    }
    Ok(map.into_iter().collect())
}

fn gen_registry(algos: &[Algo]) -> Res<String> {
    let fast = fast_impl(algos)?;
    let mut s = String::new();
    s.push_str("// @generated by `cargo xtask gen` from algos/**/algo.toml. DO NOT EDIT.\n\n");
    s.push_str("use crate::{AlgoInfo, Ctor};\n");
    s.push_str("#[allow(unused_imports)]\n");
    s.push_str("use nextssl_core::{Kind, Len, ParamSpec, ParamType, Sizes, Status, Tier};\n\n");
    s.push_str("pub static ALGORITHMS: &[AlgoInfo] = &[\n");
    for a in algos {
        let lib = lib_ident(&a.id);
        let kind = variant("kind", &a.kind);
        if let Some(g) = cfg_gate(a) {
            let _ = writeln!(s, "    #[cfg({g})]");
        }
        let _ = writeln!(s, "    AlgoInfo {{");
        let _ = writeln!(s, "        id: {:?},", a.id);
        let _ = writeln!(s, "        kind: Kind::{kind},");
        let _ = writeln!(s, "        category: {:?},", a.category);
        let _ = writeln!(s, "        family: {:?},", a.family);
        let _ = writeln!(s, "        aliases: {},", rust_str_list(&a.aliases));
        let _ = writeln!(s, "        tier: Tier::{},", variant("", &a.tier));
        let _ = writeln!(s, "        status: Status::{},", variant("", &a.status));
        let _ = writeln!(s, "        standards: {},", rust_str_list(&a.standards));
        let _ = writeln!(s, "        license: {:?},", a.upstream.license);
        let _ = writeln!(s, "        copyleft: {},", a.copyleft);
        let _ = writeln!(s, "        c_backed: {},", c_backed(a, algos));
        let _ = writeln!(s, "        fips: {},", a.fips);
        let _ = match a.cose_alg {
            Some(n) => writeln!(s, "        cose_alg: Some({n}),"),
            None => writeln!(s, "        cose_alg: None,"),
        };
        let _ = writeln!(s, "        oid: {:?},", a.oid);
        let _ = writeln!(s, "        sizes: {},", a.sizes.rust());
        if a.params.is_empty() {
            let _ = writeln!(s, "        params: &[],");
        } else {
            let _ = writeln!(s, "        params: &[");
            for (n, p) in &a.params {
                let ty = match p.ty.as_str() {
                    "u32" => "U32".to_string(),
                    "u64" => "U64".to_string(),
                    "bytes" => "Bytes".to_string(),
                    "enum" => format!("Enum({})", rust_str_list(&p.values)),
                    _ => "Str".to_string(),
                };
                let def = match &p.default {
                    Some(ParamDefault::Num(d)) => format!("Some({d})"),
                    // enum default: index of the value in `values` (validated to exist)
                    Some(ParamDefault::Text(t)) => {
                        let i = p.values.iter().position(|v| v == t).unwrap_or(0);
                        format!("Some({i})")
                    }
                    None => "None".into(),
                };
                let _ = writeln!(
                    s,
                    "            ParamSpec {{ name: {n:?}, ty: ParamType::{ty}, min: {}, max: {}, required: {}, default: {def} }},",
                    p.min,
                    p.max.unwrap_or(0),
                    p.required
                );
            }
            let _ = writeln!(s, "        ],");
        }
        let tests: Vec<String> = a
            .params
            .iter()
            .filter_map(|(n, p)| p.test_value.as_ref().map(|v| format!("({n:?}, {v:?})")))
            .collect();
        let _ = writeln!(s, "        test_params: &[{}],", tests.join(", "));
        let _ = writeln!(s, "        dir: {:?},", a.dir);
        let _ = writeln!(s, "        kat: {},", rust_str_list(&a.kat.files));
        let _ = match (&a.smoke, &a.smoke_reason) {
            (Some(_), Some(r)) => writeln!(s, "        smoke_skip: Some({r:?}),"),
            _ => writeln!(s, "        smoke_skip: None,"),
        };
        let _ = writeln!(s, "        ctor: Ctor::{kind}({lib}::new),");
        let _ = writeln!(s, "    }},");
    }
    s.push_str("];\n");
    s.push_str(
        "\n/// Core id -> faster crate of the same algorithm (profiles/*.toml `[impl]`, evidence \"kat\" only).\n",
    );
    s.push_str("/// The safe API constructs the faster crate under the core id; the root API takes ids as named.\n");
    s.push_str("pub static FAST_IMPL: &[(&str, &str)] = &[\n");
    for (id, f) in &fast {
        let _ = writeln!(s, "    ({id:?}, {f:?}),");
    }
    s.push_str("];\n");
    Ok(s)
}

/// Formats generated Rust with rustfmt so `cargo fmt --check` stays green.
fn rustfmt(src: String) -> Res<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("rustfmt")
        .args(["--edition", "2021"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("rustfmt: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("rustfmt stdin")?
        .write_all(src.as_bytes())
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("rustfmt failed on generated code".into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n"))
}

/// cfg predicate of one `exclude_targets` entry.
pub(crate) fn target_cfg(t: &str) -> Option<&'static str> {
    match t {
        "msvc" => Some("target_env = \"msvc\""),
        "wasm32" => Some("target_arch = \"wasm32\""),
        _ => None,
    }
}

/// `not(..)` predicate of an algorithm's excluded targets, if any.
pub(crate) fn target_gate(a: &Algo) -> Option<String> {
    let preds: Vec<&str> = a
        .exclude_targets
        .iter()
        .filter_map(|t| target_cfg(t))
        .collect();
    match preds.len() {
        0 => None,
        1 => Some(format!("not({})", preds[0])),
        _ => Some(format!("not(any({}))", preds.join(", "))),
    }
}

/// Products: one per `profiles/<name>.toml` (CommonSSL, TinySSL). A product build is the registry
/// with feature `<name>` instead of `full`: the profile's `[core]` ids and their fast crates
/// (`FAST_IMPL`, the crates the safe API really constructs), nothing else.
#[derive(Default)]
pub(crate) struct Products {
    /// Product names, sorted.
    names: Vec<String>,
    /// Id -> products that contain it.
    of: BTreeMap<String, Vec<String>>,
}

/// Set once per `gen` run ([`init_products`]); unset (unit tests) means no products.
static PRODUCTS: std::sync::OnceLock<Products> = std::sync::OnceLock::new();

fn products() -> &'static Products {
    static NONE: std::sync::OnceLock<Products> = std::sync::OnceLock::new();
    PRODUCTS
        .get()
        .unwrap_or_else(|| NONE.get_or_init(Products::default))
}

/// Feature names a product may not take (they mean something else in the generated Cargo files).
const RESERVED_FEATURES: &[&str] = &[
    "default",
    "full",
    "copyleft",
    "all-heavy",
    "compose-all",
    "testing",
];

/// Reads the products from `profiles/*.toml` for the algorithms being generated. A profile id that
/// is not among `algos` is skipped (tools/profile_check.py reports it); a product may not contain a
/// copyleft or heavy algorithm, which only its own feature can enable.
fn init_products(algos: &[Algo]) -> Res<()> {
    let fast: BTreeMap<String, String> = fast_impl(algos)?.into_iter().collect();
    let by_id: BTreeMap<&str, &Algo> = algos.iter().map(|a| (a.id.as_str(), a)).collect();
    let heavy = heavy_features(algos);
    let mut p = Products::default();
    let mut files: Vec<PathBuf> = std::fs::read_dir(root().join("profiles"))
        .map_err(|e| format!("profiles/: {e}"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|f| f.extension().is_some_and(|x| x == "toml"))
        .collect();
    files.sort();
    for f in files {
        let name = f
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("{}: bad file name", f.display()))?
            .to_string();
        if RESERVED_FEATURES.contains(&name.as_str()) || heavy.contains_key(&name) {
            return Err(format!(
                "profiles/{name}.toml: `{name}` is a reserved feature name"
            ));
        }
        let t: toml::Table = std::fs::read_to_string(&f)
            .map_err(|e| format!("{}: {e}", f.display()))?
            .parse()
            .map_err(|e| format!("{}: {e}", f.display()))?;
        let core = t
            .get("core")
            .and_then(|v| v.as_table())
            .ok_or_else(|| format!("profiles/{name}.toml: no [core]"))?;
        // This product's own `[impl]`: a fast crate another profile picks is not built in here (the
        // registry then constructs the algorithm's own crate, as `fast_impl_in` finds no such entry).
        let own_impl: BTreeMap<String, String> = t
            .get("impl")
            .and_then(|v| v.as_table())
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let mut ids: BTreeSet<String> = BTreeSet::new();
        // `[compat]`: classical and category 1/2 algorithms built in for interoperability (outside the
        // strict level; tools/profile_check.py checks both tables).
        let empty = toml::Table::new();
        let compat = match t.get("compat") {
            Some(v) => v
                .as_table()
                .ok_or_else(|| format!("profiles/{name}.toml: [compat] is not a table"))?,
            None => &empty,
        };
        for (sect, role, list) in core
            .iter()
            .map(|(r, l)| ("core", r, l))
            .chain(compat.iter().map(|(r, l)| ("compat", r, l)))
        {
            let list = list
                .as_array()
                .ok_or_else(|| format!("profiles/{name}.toml: {sect}.{role} is not a list"))?;
            for v in list {
                let id = v.as_str().ok_or_else(|| {
                    format!("profiles/{name}.toml: {sect}.{role} has a non-string")
                })?;
                if by_id.contains_key(id) {
                    ids.insert(id.to_string());
                    if let Some(fid) = fast.get(id).filter(|f| own_impl.get(id) == Some(*f)) {
                        ids.insert(fid.clone());
                    }
                }
            }
        }
        for id in &ids {
            let a = by_id[id.as_str()];
            if a.copyleft || a.feature.is_some() {
                return Err(format!(
                    "profiles/{name}.toml: {id} is copyleft or heavy; a product cannot contain it"
                ));
            }
            // A product ships to people who must be able to read its licenses: no code without a
            // recorded license grant (docs/DECISIONS.md, 2026-12-17).
            if a.upstream.license.contains("NOASSERTION") {
                return Err(format!(
                    "profiles/{name}.toml: {id} has no recorded license (NOASSERTION); a product cannot contain it"
                ));
            }
            p.of.entry(id.clone()).or_default().push(name.clone());
        }
        p.names.push(name);
    }
    let _ = PRODUCTS.set(p);
    Ok(())
}

/// `crates/nextssl-ffi/src/defaults.rs`: the `[defaults]` of the profile the library is built as. A build with every
/// algorithm (`full`) uses CommonSSL's; the per-role ids are checked by tools/profile_check.py.
fn gen_defaults() -> Res<String> {
    let mut s = String::from(
        "// @generated by `cargo xtask gen` from profiles/*.toml `[defaults]`. DO NOT EDIT.\n\n\
         //! Default algorithm per role, of the profile this library is built as.\n",
    );
    for (name, cfg) in [
        (
            "commonssl",
            "any(feature = \"commonssl\", not(feature = \"tinyssl\"), feature = \"full\")",
        ),
        (
            "tinyssl",
            "all(feature = \"tinyssl\", not(any(feature = \"commonssl\", feature = \"full\")))",
        ),
    ] {
        let f = root().join("profiles").join(format!("{name}.toml"));
        let t: toml::Table = std::fs::read_to_string(&f)
            .map_err(|e| format!("{}: {e}", f.display()))?
            .parse()
            .map_err(|e| format!("{}: {e}", f.display()))?;
        let d = t
            .get("defaults")
            .and_then(|v| v.as_table())
            .ok_or_else(|| format!("profiles/{name}.toml: no [defaults]"))?;
        let _ = writeln!(
            s,
            "\n#[cfg({cfg})]\npub static DEFAULTS: &[(&str, &str)] = &["
        );
        for (role, id) in d {
            let id = id
                .as_str()
                .ok_or_else(|| format!("profiles/{name}.toml: defaults.{role} is not a string"))?;
            // The ABI names the role after the algorithm kind.
            let role = if role == "password" { "pwhash" } else { role };
            let _ = writeln!(s, "    ({role:?}, {id:?}),");
        }
        s.push_str("];\n");
    }
    Ok(s)
}

/// `cfg(..)` predicate that gates an algorithm: `copyleft`, its heavy `feature`, its excluded
/// targets, or a combination. Every other algorithm is in `full` (the default) and in the products
/// that contain it.
pub(crate) fn cfg_gate(a: &Algo) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if a.copyleft {
        parts.push("feature = \"copyleft\"".into());
    }
    if let Some(f) = &a.feature {
        parts.push(format!("feature = {f:?}"));
    }
    if !a.copyleft && a.feature.is_none() {
        match products().of.get(&a.id) {
            Some(ps) => {
                let fs: Vec<String> = ps.iter().map(|p| format!("feature = {p:?}")).collect();
                parts.push(format!("any(feature = \"full\", {})", fs.join(", ")));
            }
            None => parts.push("feature = \"full\"".into()),
        }
    }
    if let Some(t) = target_gate(a) {
        parts.push(t);
    }
    match parts.len() {
        0 => None,
        1 => Some(parts.remove(0)),
        _ => Some(format!("all({})", parts.join(", "))),
    }
}

/// Heavy feature name -> crate names that it enables, sorted.
fn heavy_features(algos: &[Algo]) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for a in algos {
        if let Some(f) = &a.feature {
            m.entry(f.clone()).or_default().push(crate_name(&a.id));
        }
    }
    m
}

/// The generated `[features]` block of a crate above the registry: `default = ["full"]`, and `full`
/// and every product forward to `forward` (the crates below it that have them); with `heavy`, every
/// heavy feature forwards to the registry and `all-heavy` turns them all on.
fn root_feature_block(
    algos: &[Algo],
    forward: &[&str],
    heavy_too: bool,
    extra: &[(&str, &str)],
) -> String {
    let mut s = String::from("default = [\"full\"]\n");
    for f in std::iter::once("full").chain(products().names.iter().map(|n| n.as_str())) {
        let mut to: Vec<String> = forward.iter().map(|c| format!("\"{c}/{f}\"")).collect();
        to.extend(
            extra
                .iter()
                .filter(|(k, _)| *k == f)
                .map(|(_, v)| format!("{v:?}")),
        );
        let _ = writeln!(s, "{f} = [{}]", to.join(", "));
    }
    if heavy_too {
        let heavy = heavy_features(algos);
        for f in heavy.keys() {
            let _ = writeln!(s, "{f} = [\"nextssl-registry/{f}\"]");
        }
        let all: Vec<String> = heavy.keys().map(|f| format!("{f:?}")).collect();
        let _ = writeln!(s, "all-heavy = [{}]", all.join(", "));
    }
    s
}

fn gen_nextssl_cargo(algos: &[Algo]) -> Res<String> {
    gen_feature_cargo(
        "crates/nextssl/Cargo.toml",
        algos,
        &["nextssl-registry"],
        false,
        &[],
    )
}

fn gen_root_cargo(algos: &[Algo]) -> Res<String> {
    gen_feature_cargo(
        "crates/nextssl-root/Cargo.toml",
        algos,
        &["nextssl-registry", "nextssl"],
        true,
        &[],
    )
}

/// Same generated feature block for `nextssl-ffi`, so the C ABI can be built with every heavy
/// algorithm, or as one product, without hand-listing the features.
fn gen_ffi_cargo(algos: &[Algo]) -> Res<String> {
    gen_feature_cargo(
        "crates/nextssl-ffi/Cargo.toml",
        algos,
        &["nextssl-registry", "nextssl", "nextssl-root"],
        true,
        // TLS: the CommonSSL-only algorithms of nextssl-tls (TinySSL builds leave them out).
        &[
            ("full", "nextssl-tls/commonssl"),
            ("commonssl", "nextssl-tls/commonssl"),
        ],
    )
}

fn gen_feature_cargo(
    rel: &str,
    algos: &[Algo],
    forward: &[&str],
    heavy_too: bool,
    extra: &[(&str, &str)],
) -> Res<String> {
    let path = root().join(rel);
    let cur = std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())?
        .replace("\r\n", "\n");
    let begin = "# BEGIN GENERATED FEATURES (cargo xtask gen)\n";
    let end = "# END GENERATED FEATURES";
    let b = cur
        .find(begin)
        .ok_or_else(|| format!("{rel}: BEGIN FEATURES marker missing"))?;
    let e = cur
        .find(end)
        .ok_or_else(|| format!("{rel}: END FEATURES marker missing"))?;
    Ok(format!(
        "{}{}{}",
        &cur[..b + begin.len()],
        root_feature_block(algos, forward, heavy_too, extra),
        &cur[e..]
    ))
}

/// Rewrites the generated blocks of the registry `Cargo.toml` (dependencies and features).
/// Copyleft and heavy algorithms are optional dependencies enabled only by their feature.
fn splice_registry_cargo(cur: &str, algos: &[Algo]) -> Res<String> {
    let cur = cur.replace("\r\n", "\n");
    let mut out = cur.clone();
    let mut deps = String::new();
    let mut feat: Vec<String> = Vec::new();
    let mut full: Vec<String> = Vec::new();
    let mut prod: BTreeMap<&str, Vec<String>> = products()
        .names
        .iter()
        .map(|n| (n.as_str(), Vec::new()))
        .collect();
    // Every algorithm is optional: `full` (the default) has all but copyleft and heavy ones, a product
    // only its own.
    for a in algos {
        let _ = writeln!(
            deps,
            "{} = {{ path = \"../../algos/{}\", optional = true }}",
            crate_name(&a.id),
            a.dir
        );
        let dep = format!("\"dep:{}\"", crate_name(&a.id));
        if a.copyleft {
            feat.push(dep);
        } else if a.feature.is_none() {
            for p in products().of.get(&a.id).into_iter().flatten() {
                if let Some(v) = prod.get_mut(p.as_str()) {
                    v.push(dep.clone());
                }
            }
            full.push(dep);
        }
    }
    let mut feats = format!("full = [{}]\n", full.join(", "));
    for (p, v) in &prod {
        let _ = writeln!(feats, "{p} = [{}]", v.join(", "));
    }
    let _ = writeln!(feats, "copyleft = [{}]", feat.join(", "));
    let heavy = heavy_features(algos);
    for (f, crates) in &heavy {
        let deps: Vec<String> = crates.iter().map(|c| format!("\"dep:{c}\"")).collect();
        let _ = writeln!(feats, "{f} = [{}]", deps.join(", "));
    }
    let all: Vec<String> = heavy.keys().map(|f| format!("{f:?}")).collect();
    let _ = writeln!(feats, "all-heavy = [{}]", all.join(", "));
    for (what, body) in [("DEPENDENCIES", deps), ("FEATURES", feats)] {
        let begin = format!("# BEGIN GENERATED {what} (cargo xtask gen)\n");
        let end = format!("# END GENERATED {what}");
        let b = out
            .find(&begin)
            .ok_or(format!("registry Cargo.toml: BEGIN {what} marker missing"))?;
        let e = out
            .find(&end)
            .ok_or(format!("registry Cargo.toml: END {what} marker missing"))?;
        out = format!("{}{}{}", &out[..b + begin.len()], body, &out[e..]);
    }
    Ok(out)
}

fn gen_registry_cargo(algos: &[Algo]) -> Res<String> {
    let path = root().join("crates/nextssl-registry/Cargo.toml");
    let cur = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    splice_registry_cargo(&cur, algos)
}

#[derive(Serialize)]
struct Doc<'a> {
    generated_by: &'static str,
    algorithms: &'a [Algo],
}

fn gen_json(algos: &[Algo]) -> String {
    let doc = Doc {
        generated_by: "cargo xtask gen",
        algorithms: algos,
    };
    let mut s = serde_json::to_string_pretty(&doc).expect("json");
    s.push('\n');
    s
}

fn gen_header() -> Res<String> {
    let dir = root().join("crates/nextssl-ffi");
    let cfg = cbindgen::Config::from_file(dir.join("cbindgen.toml"))?;
    let bindings = cbindgen::Builder::new()
        .with_crate(&dir)
        .with_config(cfg)
        .generate()
        .map_err(|e| format!("cbindgen: {e}"))?;
    let mut buf = Vec::new();
    bindings.write(&mut buf);
    let s = String::from_utf8(buf).map_err(|e| e.to_string())?;
    Ok(s.replace("\r\n", "\n"))
}

/// `gen --only FILE`: rewrites the registry, root and ffi tables for the listed ids alone (one per
/// line, `#` comments). Used by the fuzz-smoke container on its own copy of the sources, so the fuzz
/// binaries link only the algorithms the fuzz targets reach; never run it on a checkout to commit.
fn run_gen_only(list: &str) -> Res<()> {
    let text = std::fs::read_to_string(list).map_err(|e| format!("{list}: {e}"))?;
    let want: BTreeSet<&str> = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .collect();
    let all = load()?;
    let known: BTreeSet<String> = all.iter().map(|a| a.id.clone()).collect();
    let unknown: Vec<&&str> = want.iter().filter(|id| !known.contains(**id)).collect();
    if !unknown.is_empty() {
        return Err(format!("{list}: ids not registered: {unknown:?}"));
    }
    let algos: Vec<Algo> = all
        .into_iter()
        .filter(|a| want.contains(a.id.as_str()))
        .collect();
    init_products(&algos)?;
    let r = root();
    let root_lib = std::fs::read_to_string(r.join("crates/nextssl-root/src/lib.rs"))
        .map_err(|e| format!("nextssl-root lib.rs: {e}"))?
        .replace("\r\n", "\n");
    let outputs: Vec<(PathBuf, String)> = vec![
        (
            r.join("crates/nextssl-registry/src/generated.rs"),
            rustfmt(gen_registry(&algos)?)?,
        ),
        (
            r.join("crates/nextssl-registry/Cargo.toml"),
            gen_registry_cargo(&algos)?,
        ),
        (
            r.join("crates/nextssl/Cargo.toml"),
            gen_nextssl_cargo(&algos)?,
        ),
        (
            r.join("crates/nextssl-root/Cargo.toml"),
            gen_root_cargo(&algos)?,
        ),
        (
            r.join("crates/nextssl-ffi/Cargo.toml"),
            gen_ffi_cargo(&algos)?,
        ),
        (
            r.join("crates/nextssl-ffi/src/defaults.rs"),
            rustfmt(gen_defaults()?)?,
        ),
        (
            r.join("crates/nextssl-root/src/generated.rs"),
            rustfmt(rootgen::gen_root(&algos, &root_lib)?)?,
        ),
    ];
    for (p, content) in &outputs {
        std::fs::write(p, content).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    println!(
        "{} of {} algorithms kept ({list})",
        algos.len(),
        known.len()
    );
    Ok(())
}

fn run_gen(check: bool) -> Res<()> {
    let algos = load()?;
    init_products(&algos)?;
    let r = root();
    let root_lib = std::fs::read_to_string(r.join("crates/nextssl-root/src/lib.rs"))
        .map_err(|e| format!("nextssl-root lib.rs: {e}"))?
        .replace("\r\n", "\n");
    let mut outputs: Vec<(PathBuf, String)> = vec![
        (
            r.join("crates/nextssl-registry/src/generated.rs"),
            rustfmt(gen_registry(&algos)?)?,
        ),
        (
            r.join("crates/nextssl-registry/Cargo.toml"),
            gen_registry_cargo(&algos)?,
        ),
        (
            r.join("crates/nextssl/Cargo.toml"),
            gen_nextssl_cargo(&algos)?,
        ),
        (
            r.join("crates/nextssl-root/Cargo.toml"),
            gen_root_cargo(&algos)?,
        ),
        (
            r.join("crates/nextssl-ffi/Cargo.toml"),
            gen_ffi_cargo(&algos)?,
        ),
        (
            r.join("crates/nextssl-ffi/src/defaults.rs"),
            rustfmt(gen_defaults()?)?,
        ),
        (
            r.join("crates/nextssl-root/src/generated.rs"),
            rustfmt(rootgen::gen_root(&algos, &root_lib)?)?,
        ),
        (
            r.join("crates/nextssl-compose/src/generated.rs"),
            rustfmt(composegen::gen_compose(&algos)?)?,
        ),
        (
            r.join("crates/nextssl-compose/Cargo.toml"),
            composegen::gen_compose_cargo(&algos)?,
        ),
        (r.join("docs/algo.generated.json"), gen_json(&algos)),
        (
            r.join("crates/nextssl-ffi/include/nextssl.h"),
            gen_header()?,
        ),
    ];
    outputs.extend(targets::outputs(&r, &algos)?);
    let mut stale = Vec::new();
    for (p, content) in &outputs {
        let cur = std::fs::read_to_string(p)
            .unwrap_or_default()
            .replace("\r\n", "\n");
        if &cur != content {
            if check {
                stale.push(p.display().to_string());
            } else {
                if let Some(d) = p.parent() {
                    std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
                }
                std::fs::write(p, content).map_err(|e| format!("{}: {e}", p.display()))?;
                println!("wrote {}", p.strip_prefix(&r).unwrap_or(p).display());
            }
        }
    }
    if !stale.is_empty() {
        return Err(format!(
            "generated files are stale (run `cargo xtask gen`): {stale:?}"
        ));
    }
    println!("{} algorithms ok", algos.len());
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = match args.first().map(String::as_str) {
        Some("gen") => match args.iter().position(|a| a == "--only") {
            Some(i) => match args.get(i + 1) {
                Some(list) => run_gen_only(list),
                None => Err("gen --only needs a file of algorithm ids".into()),
            },
            None => run_gen(args.iter().any(|a| a == "--check")),
        },
        Some("check-symbols") => symbols::run(),
        Some("build-link") => buildlink::run(args.iter().any(|a| a == "--check")),
        Some("new") => scaffold::run(&args[1..]),
        _ => Err(
            "usage: cargo xtask gen [--check | --only FILE] | check-symbols | build-link [--check] | new <category>/<family>/<id> ..."
                .to_string(),
        ),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn algo(extra: &str, kind: &str) -> Algo {
        let (top, tables) = extra
            .split_once("[sizes]")
            .map_or((extra, String::new()), |(t, s)| (t, format!("[sizes]{s}")));
        let text = format!(
            "id = \"x\"\nkind = \"{kind}\"\ncategory = \"c\"\nfamily = \"f\"\ntier = \"safe\"\nstatus = \"active\"\n\
             cose_alg = -7\noid = \"1.2.3\"\n{top}\nupstream = {{ crate = \"x\", version = \"=1.0.0\", license = \"MIT\" }}\n\
             [kat]\nfiles = [\"kat/a.json\"]\n{tables}\n"
        );
        let mut a: Algo = toml::from_str(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        a.dir = "c/f/x".into();
        a
    }

    #[test]
    fn copyleft_algorithms_are_feature_gated_in_code_and_cargo() {
        let mut free = algo("", "pow");
        free.id = "free".into();
        let mut gpl = algo("copyleft = true", "pow");
        gpl.id = "gpl-thing".into();
        gpl.dir = "c/f/gpl-thing".into();
        let code = gen_registry(&[free, gpl]).unwrap();
        assert!(code
            .contains("#[cfg(feature = \"copyleft\")]\n    AlgoInfo {\n        id: \"gpl-thing\""));
        assert!(
            code.contains("#[cfg(feature = \"full\")]\n    AlgoInfo {\n        id: \"free\""),
            "every other entry is in `full`"
        );
        assert_eq!(code.matches("#[cfg(feature").count(), 2);
        assert!(code.contains("cose_alg: Some(-7)") && code.contains("oid: \"1.2.3\""));
        assert!(code.contains("Ctor::Pow(nextssl_algo_gpl_thing::new)"));

        let mut free = algo("", "pow");
        free.id = "free".into();
        let mut gpl = algo("copyleft = true", "pow");
        gpl.id = "gpl-thing".into();
        gpl.dir = "c/f/gpl-thing".into();
        let cur = "[dependencies]\n# BEGIN GENERATED DEPENDENCIES (cargo xtask gen)\n# END GENERATED DEPENDENCIES\n[features]\n# BEGIN GENERATED FEATURES (cargo xtask gen)\n# END GENERATED FEATURES\n";
        let out = splice_registry_cargo(cur, &[free, gpl]).unwrap();
        assert!(
            out.contains("nextssl-algo-free = { path = \"../../algos/c/f/x\", optional = true }")
        );
        assert!(out.contains("full = [\"dep:nextssl-algo-free\"]"));
        assert!(out.contains(
            "nextssl-algo-gpl-thing = { path = \"../../algos/c/f/gpl-thing\", optional = true }"
        ));
        assert!(out.contains("copyleft = [\"dep:nextssl-algo-gpl-thing\"]"));
        // regenerating from a different algorithm set replaces the blocks
        assert!(!splice_registry_cargo(&out, &[])
            .unwrap()
            .contains("gpl-thing"));
    }

    #[test]
    fn sizes_are_required_per_kind_and_rendered() {
        let a = algo("", "aead");
        let core = a.sizes.to_core().unwrap();
        assert_eq!(core.missing_for(Kind::Aead), Some("key"));
        let a = algo(
            "[sizes]\nkey = 32\nnonce = { min = 8, max = 12 }\ntag = 16",
            "aead",
        );
        assert!(a.sizes.to_core().unwrap().missing_for(Kind::Aead).is_none());
        assert_eq!(
            a.sizes.rust(),
            "Sizes { key: Some(Len::fixed(32)), nonce: Some(Len::range(8, 12)), tag: Some(Len::fixed(16)), ..Sizes::NONE }"
        );
        assert_eq!(algo("", "pow").sizes.rust(), "Sizes::NONE");
        let bad = algo("[sizes]\nkey = { min = 9, max = 3 }", "mac");
        assert!(bad.sizes.to_core().unwrap_err().contains("min > max"));
    }

    #[test]
    fn every_kind_generates_a_ctor_variant_that_exists() {
        for k in Kind::ALL {
            let mut a = algo("", k.as_str());
            a.id = "x".into();
            let code = gen_registry(&[a]).unwrap();
            assert!(code.contains(&format!("kind: Kind::{k:?},")), "{k:?}");
            assert!(code.contains(&format!("ctor: Ctor::{k:?}(")), "{k:?}");
        }
    }
}

#[cfg(test)]
mod param_tests {
    use super::*;

    fn param(text: &str) -> Param {
        toml::from_str(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
    }

    #[test]
    fn existing_numeric_params_still_validate() {
        let p = param("type = \"u32\"\nmin = 1\nmax = 10\ndefault = 3\n");
        assert!(validate_param("t", &p).is_ok());
        let p = param("type = \"u32\"\nmin = 1\nmax = 10\ndefault = 11\n");
        assert!(validate_param("t", &p).is_err());
        let p = param("type = \"str\"\nmin = 0\nmax = 8\n");
        assert!(validate_param("custom", &p).is_ok());
    }

    #[test]
    fn enum_rules() {
        let ok = param("type = \"enum\"\nvalues = [\"a\", \"b\"]\ndefault = \"b\"\n");
        assert!(validate_param("hash", &ok).is_ok());
        for bad in [
            "type = \"enum\"\nvalues = []\n",
            "type = \"enum\"\nvalues = [\"a\", \"a\"]\n",
            "type = \"enum\"\nvalues = [\"a\"]\ndefault = \"z\"\n",
            "type = \"enum\"\nvalues = [\"a\"]\ndefault = 0\n",
            "type = \"enum\"\nvalues = [\"a\"]\nmax = 3\n",
            "type = \"u32\"\nmin = 0\nmax = 3\nvalues = [\"a\"]\n",
        ] {
            assert!(validate_param("hash", &param(bad)).is_err(), "{bad}");
        }
        // generated spec: enum with default index
        let mut a = Algo::__test_default();
        a.params.insert("hash".into(), ok);
        let code = gen_registry(&[a]).unwrap();
        assert!(
            code.contains("ty: ParamType::Enum(&[\"a\", \"b\"])"),
            "{code}"
        );
        assert!(code.contains("default: Some(1)"));
    }

    #[test]
    fn required_str_needs_test_value() {
        let ok = param("type = \"str\"\nmin = 1\nmax = 8\nrequired = true\ntest_value = \"ab\"\n");
        assert!(validate_param("hrp", &ok).is_ok());
        let no_tv = param("type = \"str\"\nmin = 1\nmax = 8\nrequired = true\n");
        assert!(validate_param("hrp", &no_tv).is_err());
        let long =
            param("type = \"str\"\nmin = 1\nmax = 2\nrequired = true\ntest_value = \"abc\"\n");
        assert!(validate_param("hrp", &long).is_err());
        let num = param("type = \"u32\"\nmin = 1\nmax = 2\nrequired = true\n");
        assert!(validate_param("n", &num).is_err());
        let bytes = |v: &str| {
            param(&format!(
                "type = \"bytes\"\nmin = 1\nmax = 2\nrequired = true\ntest_value = \"{v}\"\n"
            ))
        };
        assert!(validate_param("b", &bytes("00ff")).is_ok());
        for bad in ["", "0", "0g", "000000"] {
            assert!(validate_param("b", &bytes(bad)).is_err());
        }
        let mut a = Algo::__test_default();
        a.params.insert("hrp".into(), ok);
        assert!(gen_registry(&[a])
            .unwrap()
            .contains("test_params: &[(\"hrp\", \"ab\")]"));
    }
}

#[cfg(test)]
impl Algo {
    fn __test_default() -> Algo {
        let text = "id = \"x\"\nkind = \"encoding\"\ncategory = \"c\"\nfamily = \"f\"\ntier = \"safe\"\nstatus = \"active\"\n\
                    upstream = { crate = \"x\", version = \"=1.0.0\", license = \"MIT\" }\n[kat]\nfiles = [\"kat/a.json\"]\n";
        let mut a: Algo = toml::from_str(text).unwrap();
        a.dir = "c/f/x".into();
        a
    }
}
