# Contributing to NextSSL

`REBUILD_PLAN.md` is the architecture and `docs/UPSTREAM_CHANGES.md` lists every change made to upstream
code. This file holds the working rules for anyone (person or AI agent) who builds, tests or pushes.

## How to contribute

NextSSL uses GitHub issues and pull requests.

1. **Bug or idea:** open an issue with the bug report or feature request form
   (<https://github.com/QudsLab/NextSSL/issues/new/choose>). Questions go to
   [Discussions](https://github.com/QudsLab/NextSSL/discussions).
2. **Security problem:** never in a public issue. Follow [SECURITY.md](SECURITY.md).
3. **Change:** fork the repository, make the change on a branch and open a pull request against `main`. Say what changes and
   why, and name the source (standard, paper or upstream commit) of every cryptographic claim. For a large change or a new
   algorithm, open an issue first.
4. A maintainer reviews every pull request, and the CI checks must pass before it is merged.

### What a change must meet

- **No hand-written cryptography.** Algorithm code comes unchanged from a named upstream at a pinned commit, with its license.
  Changes to upstream code are listed as patches with a reason.
- **Tests come with the change.** New functionality needs automated tests in the same pull request. A new algorithm needs
  published test vectors in its `kat/` folder; when none exist, a round-trip test, and the algorithm stays outside the safe API.
  A bug fix needs a test that fails without it, where that is practical.
- **No warnings.** `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --all --check` must pass.
- **Generated files are generated.** Edit `algo.toml` and run `cargo xtask gen`; never edit a generated file by hand.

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
| C library cache (nextssl-cbuild) | CI: one merged copy per platform or docker layer, `ghcr.io/<owner>/nextssl-cache:ccache-<platform>`; local: `D:/Dev/nextssl-cache/{linux,wasm,msvc,asan}` (`fasttest.py --pull-ci LAYERS` adds CI's) | every input digest of the library | its inputs change |
| Object cache (sccache): C objects (Linux, macOS) and Rust library crates (every OS, `RUSTC_WRAPPER`; docker layers except miri) | CI: `ghcr.io/<owner>/nextssl-cache:sccache-<platform>` | preprocessed source or crate sources, compiler, flags | the file or its flags change |
| Cargo target dirs (test binaries, build scripts, clippy, links) | CI: one per job, `ghcr.io/<owner>/nextssl-cache:target-<platform>-<shard>`, with the build-time mtime of every tracked file (`tools/ci_ghcr_cache.py mtimes-*`); local: Docker volumes `nsl-target`, `nsl-wasm-target` | cargo (file times, flags, toolchain) | toolchain change |
| Test result cache (`tools/testrun.py`) | CI: `results-v1-<platform>-base-<run>` (Actions cache; docker layers also `ghcr.io/<owner>/nextssl-cache:results-<layer>`); local: `D:/Dev/nextssl-cache/results/<layer>` | the crate's family files and path dependencies, every `Cargo.toml`, `Cargo.lock`, `third_party/`, `rust-toolchain.toml`, `.cargo/`, compiler versions, keyed environment, test options; `tools/testrun.py` and `docker/` enter as a frozen value (`RESULT_KEY_EPOCH`) | any keyed input changes |

How the CI keeps them shard-independent: every shard restores the platform's merged entry, uploads
only what it added (`tools/ci_cache_merge.py delta`, artifact `cachedelta-<platform>-<shard>`, also
for failed and cancelled shards), and one `combine` job per platform and docker layer, at the end of the
run (after every test job, right before the release), folds all deltas into the next merged entry and
deletes the older ones; no merge sits between the stages. Compile caches are stored on every non-PR run
(pushes and manual or publish runs). A shard first asks testrun which crates it must build (`--plan-out`);
when none, it restores no compile cache and no target directory and ends in about a minute.

The release does not wait for `asan`: its findings are listed in `docs/KNOWN_ISSUES.md` and never decide a
release, so only `combine / docker *` runs after it. Job limits for a docker layer go into a mounted cargo config
file, never into `CARGO_BUILD_JOBS`: every `CARGO_*` variable is part of the result keys.

**The catalog crates are one fixed group.** `nextssl`, `-compose`, `-ffi`, `-registry`, `-root` and `-wasm` link every
algorithm, and cargo picks the features of shared dependencies (serde, syn, zerocopy) from the list of packages in the
call. A list that lacks one of them compiles about 3,600 libraries again although nothing changed (114 minutes on
windows-x64, 2026-12-11). `tools/testrun.py` therefore always builds the whole group in one call and tests only the
crates that need it; never take a catalog crate out of that list. `catalog_extra: xtask` in ci.yml belongs to the
stored windows-x64 build and may only change together with a full rebuild there.

**Pinned on purpose:** the base image digest in `docker/Dockerfile.test` and the Rust version in `platform.yml`
(`tools/ci_rust_pin.sh`). Both are part of every key, so raising one is a full re-test: do it alone, in a run started
with `warm = yes`.

Stage order (`.github/workflows/ci.yml`): guard; layer 1 = `linux-x64` 1..15; layer 2 (after layer 1) =
`linux-x64-catalog`, `linux-arm64`, `fuzz`, `wasm-test`, `wasm-modules` 1..8, plus the slow `asan`,
`miri`, `symbols`; layer 3 (after the linux and wasm jobs of layer 2) = `macos-arm64`, `windows-x64`,
`windows-arm64`, 5 shards each; then `combine / *`, release, publish. The docker layers run through
`.github/workflows/docker-layer.yml` with the same layer and part names as before, so their cache tags
are unchanged. testrun records a crate's pass the moment its last test passed, so
a cancelled or killed shard keeps what it finished, and every layer stops itself with `--deadline`
before the job limit so the deltas are uploaded.

The large caches live in the GitHub container registry (`tools/ci_ghcr_cache.py`, oras), not in the
10 GB Actions cache, which could never hold compiled Rust. Every job stores its own target directory
also when a test failed or the run was cancelled, so the next run continues the build where the last
one stopped (run 1 compiles, run 2 fails with nothing changed, run 3 compiles nothing). Every batch
must finish in under 10 minutes (owner, 2026-12-07): build and tests stop at 8 minutes (`--deadline`,
`TESTRUN_DEADLINE`) and what was cut is continued by the next run; a manual run with `warm = yes`
(or `publish = yes`) gives 300 minutes for one cold fill. Replaced registry versions are deleted by
the guard job two hours later.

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
7. **Local cache budget (owner, 2026-12-15): all caches together <= 70 GB** (owner's range 40-80 GB). Every
   cache lives in its own known directory with a size limit and an age limit; outdated caches are deleted,
   never stacked. `python tools/cache_gc.py` measures them (table with the sum), `--apply` prunes:

   | Cache | Directory | Limit | Max age |
   |---|---|---|---|
   | cargo target (msvc host) | `target/debug` | 30 GB | - |
   | cargo target (release) | `target/release` | 5 GB | 14 days |
   | cargo target (other) | other dirs under `target/` | 3 GB | 14 days |
   | C object cache (msvc) | `D:/Dev/nextssl-cache/msvc` | 5 GB | 14 days |
   | C object cache (linux, wasm, asan) | `D:/Dev/nextssl-cache/{linux,wasm,asan}` | 10, 8, 5 GB | 14 days |
   | test result cache | `D:/Dev/nextssl-cache/results` | 1 GB | 30 days |
   | scratch | `D:/Dev/nextssl-cache/tmp` | 2 GB | 7 days |
   | source collection | `collection/` | 15 GB | (reported, pruned by hand) |
   | Docker images + volumes + build cache | `docker system df` | 25 GB | (reported, pruned with the owner's OK) |

   After every run: `python tools/cache_gc.py --apply` (fasttest.py does it in its end-of-run cleanup), and
   `docker system df` when Docker was used. Over budget = clean before the next run. When `Cargo.lock`, the
   toolchain or the build flags change, wipe the old target instead of keeping both. A cache over its limit
   loses its least recently written files down to 90 % of the limit, even when they are younger than the age
   limit. cache_gc never touches
   a target dir while cargo/rustc runs and never starts Docker or deletes a Docker volume.

## Before every push

CI starts by itself only when library code changes (`algos/`, `crates/`, `third_party/`, `fuzz/`, `xtask/`, the Cargo
files; never for `*.md`). After a change of `tools/`, `docker/` or a workflow, start `ci` by hand.

Run every command of the CI `guard` job locally: `cargo xtask gen --check`,
`python tools/upstream_changes.py --check`, `python tools/release_info.py --check`,
`python tools/licenses_gen.py --check`, rustfmt `--check` on the changed `.rs` files,
`python -m py_compile tools/*.py`. Then the fast test on linux, wasm and msvc
(`python tools/fasttest.py`). macOS is checked only by CI; say so.
