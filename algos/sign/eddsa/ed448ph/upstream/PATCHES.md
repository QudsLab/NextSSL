# Patches

Source files are verbatim. Only the manifest differs: `Cargo.toml.orig` is the original; `Cargo.toml` drops dev-dependencies,
bench/example/test targets, [workspace] and [profile] tables and turns off target auto-discovery, so the crate resolves as a
path dependency of the nextssl workspace. Directories not copied: .cargo, .git, .github, benches, book, docs, examples, extra, fuzz, scripts, target, tests.

Manifest also carries `[lints.clippy] all = "allow"` so `cargo clippy -D warnings` reports only NextSSL-owned code.
Manifest sets `[lib] test = false, doctest = false` (upstream unit tests need the dropped dev-dependencies).

Source change (nextssl, 2026-12-06): `addcarry_u64`/`subborrow_u64` (src/backend/w64/mod.rs) and `addcarry_u32`/`subborrow_u32`
(src/backend/w64/util32.rs, src/backend/w32/mod.rs) drop their `unsafe { ... }` wrapper and keep a plain block. The
`_addcarry_*`/`_subborrow_*` intrinsics are safe functions on current Rust (the pinned stable toolchain), so the wrapper raised
`unused_unsafe` warnings (CI run 47646436901). The block body and the computed values are unchanged.
