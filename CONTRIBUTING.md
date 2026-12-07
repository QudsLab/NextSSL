# Contributing to NextSSL

`REBUILD_PLAN.md` is the architecture and `docs/UPSTREAM_CHANGES.md` lists every change made to upstream
code. This file holds the working rules for anyone (person or AI agent) who builds, tests or pushes.

## Rule: always use the caches, never waste a run

Every build and test, local or CI, must reuse the existing caches. A cold rebuild of the whole catalog
costs hours of runner time (CI run 47675660587: 3 h+ on layer 2 because every cached result had been
invalidated). Before each change, push or run, ask what it will invalidate.

Two rules hold everywhere (owner, 2026-12-07):

* **A compile is never repeated while its inputs are the same.** Every C library, object and Rust
  build is reused from the cache in any shard, on any shard count.
* **A passed test is never repeated while its code is the same.** A crate whose inputs passed before
  is not built or tested again; only changed, failed or never-passed crates run.

What exists:

| Cache | Where | Keyed by | Lost when |
|---|---|---|---|
| C library cache (nextssl-cbuild) | CI: one merged entry per platform, `ccache-v1-<platform>-base-<run>`; local: `D:/Dev/nextssl-cache/{linux,wasm,msvc,asan}` | every input digest of the library | its inputs change |
| C object cache (sccache, Linux and macOS CI) | CI: `sccache-v1-<platform>-base-<run>` | preprocessed source, compiler, flags | the file or its flags change |
| Cargo target dirs | local Docker volumes `nsl-target`, `nsl-wasm-target` | cargo | volume deleted, toolchain change |
| Test result cache (`tools/testrun.py`) | CI: `results-v1-<platform>-base-<run>`; local: `D:/Dev/nextssl-cache/results/<layer>` | the crate's family files and path dependencies, every `Cargo.toml`, `Cargo.lock`, `third_party/`, `rust-toolchain.toml`, `.cargo/`, compiler versions, keyed environment, test options; `tools/testrun.py` and `docker/` enter as a frozen value (`RESULT_KEY_EPOCH`) | any keyed input changes |

How the CI keeps them shard-independent: every shard restores the platform's merged entry, uploads
only what it added (`tools/ci_cache_merge.py delta`, artifact `cachedelta-<platform>-<shard>`, also
for failed and cancelled shards), and the `cache merge` job folds all deltas into the next merged
entry and deletes the older ones. testrun records a crate's pass the moment its last test passed, so
a cancelled or killed shard keeps what it finished, and every layer stops itself with `--deadline`
before the job limit so the deltas are uploaded.

Binding rules:

1. **Know the cost before pushing.** A change to any `Cargo.toml`, `Cargo.lock`, `third_party/`,
   `rust-toolchain.toml` or `.cargo/` re-tests every crate on every platform. Batch such changes into
   one push and say in the commit message that it is a full re-test. Changing `tools/testrun.py` or
   `docker/` does not (frozen key value); bump `RESULT_KEY_EPOCH` only for a change that can make a
   passing test fail.
2. **Shard counts and weights are free** now (merged caches), but still change them only with a reason.
3. **Do not cancel a running CI by pushing** unless the run is already known to be useless. Wait for
   the run, collect every failure, fix them in one push.
4. **Local runs reuse the warm state.** Fast gate: one `python tools/fasttest.py` pass (shared C cache,
   target volumes); `-p` chunks build with other cargo features and do not warm it, and the gate must
   finish in under 15 minutes. Full layers: `python tools/fasttest.py --full base|wasm|asan|miri|symbols`
   runs docker/test.sh exactly as CI with the same preserved C cache, target volume and result cache.
5. **Never delete a cache to "start clean"** unless it is proven corrupt; say which cache and why first.
   Watch the 10 GB GitHub cache limit (`gh api repos/<owner>/<repo>/actions/cache/usage`): evicted
   entries make shards cold.
6. **Measure, then claim.** Report hit rates (sccache/ccache stats, `[testrun] result cache: N unchanged`)
   when a run is slower than expected; a low hit rate is a bug to fix, not noise.

## Before every push

Run every command of the CI `guard` job locally: `cargo xtask gen --check`,
`python tools/upstream_changes.py --check`, `python tools/release_info.py --check`,
`python tools/licenses_gen.py --check`, rustfmt `--check` on the changed `.rs` files,
`python -m py_compile tools/*.py`. Then the fast test on linux, wasm and msvc
(`python tools/fasttest.py`). macOS is checked only by CI; say so.
