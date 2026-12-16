# How AI tools are used in NextSSL

NextSSL is built by one maintainer working with AI coding assistants (mainly Anthropic's Claude). This page says what
the assistants write, what they may not write, and what checks every change must pass. It is here so that reviewers
can judge the project on facts.

## What AI writes

The project's own code: the Rust crates under `crates/`, the per-algorithm `glue.rs` and `build.rs` files, the
language bindings under `bindings/`, the tooling under `tools/` and `xtask/`, the CI workflows, and most documentation.

## What AI may not write

- **Cryptographic primitives.** Algorithm code is copied unchanged from a named upstream, pinned to a commit, with its
  license file kept next to it (`algos/*/*/*/upstream/`, recorded in each `algo.toml`). Build-time changes to
  upstream code are exact find-and-replace patches listed in [UPSTREAM_CHANGES.md](UPSTREAM_CHANGES.md).
- **The TLS protocol.** TLS 1.3 is [rustls](https://github.com/rustls/rustls), pinned and unmodified; only its
  `CryptoProvider` (the link to our algorithm crates) is ours.
- **Test vectors.** Known-answer tests replay vectors published by a standard, NIST, an RFC, Wycheproof, the
  algorithm's authors or SUPERCOP. The source of every vector set is recorded ([evidence.json](evidence.json)).

One exception exists: where the only trustworthy source is in another language, it may be ported line by line to C.
Such a port is always tier `candidate`, is reachable only through the `nextssl_root_*` API, and must match the original
in a differential test.

## Checks every change must pass

- Continuous integration on Linux (x64, ARM64), Windows (x64, ARM64), macOS (ARM64) and WebAssembly: build, Clippy,
  known-answer tests, AddressSanitizer, Miri for the Rust shell.
- Generated files (algorithm tables, feature lists, documentation) are produced by `cargo xtask gen` and checked in CI.

## What this does not replace

AI assistance and automated tests are not an independent review. No external audit of NextSSL exists yet, and the
README says so. Reviews, issues and pull requests from people are welcome; see [CONTRIBUTING.md](../CONTRIBUTING.md).
