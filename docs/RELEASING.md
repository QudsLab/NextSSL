# Releasing NextSSL (owner decision 2026-12-03)

Nothing is published by a push. A release happens only when the owner starts it by hand.
This file is hand-written (not generated).

## What runs on its own

| Trigger | What happens | Publishes anything? |
|---|---|---|
| push to `main` | workflow `ci`: guard, 5 platform chains, docker layers, wasm release build | No |
| pull request | same checks | No |

## GitHub release (all platforms, one release `v<version>`)

1. Set the version by hand in `crates/nextssl-ffi/Cargo.toml` and `crates/nextssl-wasm/Cargo.toml` (`version`, the same in
   both; the guard checks it). Never bump `[workspace.package] version` in the root `Cargo.toml`: it is a fixed internal
   version in every crate's build hash, and a bump recompiles all crates on every platform.
   Channel, label and note live in `release.toml` (`stage = "release"` or `"pre-release"`).
2. Push to `main`. Wait until `ci` is green on every job.
3. GitHub -> Actions -> `ci` -> **Run workflow** -> branch `main` -> field `publish` = `yes` -> Run.
4. The guard job checks three things: the run was started by hand, the ref is `main`, `publish` is `yes`,
   and no release `v<version>` exists yet. Only then every platform builds its archives and, when all jobs
   pass, `tools/ci_release.sh final` creates the release (with one `SHA256SUMS`).
5. To publish again, raise the version first. A version that already has a release is never overwritten.

Any other value in `publish`, a run on another branch, or a push does a normal build and test only.

## Language packages

The same run publishes them after the GitHub release exists (jobs `publish-*` of `ci.yml`, environment `release`). What each registry needs
is in [REGISTRY_SETUP.md](REGISTRY_SETUP.md). A version that is on a registry already is skipped. To publish the released version to a registry
that was added later: run `ci` by hand with `only` = `packages`.

A release is complete or does not start (owner decision 2026-12-17). Before anything is published, `tools/release_ready.py --gate`
stops the run while one of the three products has no package for a language, and the jobs `packages-check` and `registries`
build and call every package against the libraries of that run. `python tools/release_ready.py` prints what is missing.

A release starts only when every registry is set up: the first step of job `guard` names what is missing and stops the run.

After a release, when every registry shows the version (Hex after its approval): `python tools/release_sizes.py` and `python tools/readme_build.py` (sizes in the README), `bindings.yml` by hand (every package on
every system), and Hex: approve the staged release at <https://hex.pm/dashboard/staged-releases> within 7 days.

## CommonSSL and TinySSL (releases `<product>-v<version>`)

NextSSL, CommonSSL and TinySSL always have the same version and are released together (owner decision 2026-12-17). The
release run above (`publish` = `yes`) builds all three, releases nothing unless every build passes, and then publishes
`tinyssl-v<version>` and `commonssl-v<version>` with the packages for every language. They are never marked Latest (that
stays NextSSL's). The `only` values below build one part, or finish one that stopped:

- Run workflow `ci` by hand with only = `products`: every platform builds both products (tools/product_build.py:
  fat LTO, opt-level s except the fast crates of the product's `[impl]`), checks the size limit (TinySSL
  5,000,000 bytes, CommonSSL 10,000,000 bytes per shared library), packs the archives (tools/product_pkg.py),
  and checks the shipped library through its C ABI (tools/product_check.py: algorithm list, a TLS 1.3 handshake
  per profile, refused profiles) and each Python wheel (sha3-512 and ML-KEM-1024 round trips).
- only = `products-publish` does the same and then publishes (only when NextSSL of that version is released): the GitHub releases (tools/product_release.sh: five
  archives, the wheels and SHA256SUMS per product) and the wheels on PyPI (`pip install tinyssl`, `commonssl`).
- Every package carries its library; nothing is downloaded at run time.
- only = `registries` builds the packages for every language from the released archives (tools/product_lang.py; the
  WebAssembly module of npm and JSR is built from the tag `commonssl-v<version>`) and calls each one on every platform;
  only = `registries-publish` also publishes the ones that are missing.
- One version everywhere: `crates/nextssl-ffi/Cargo.toml` is the only place it is written.
  `python tools/version_check.py` compares the bindings, `... version_check.py PKG` the product packages (both run in CI),
  `... version_check.py --live` shows what each registry serves.

## Checklist before a real release

- `python tools/fasttest.py` clean on linux, wasm and msvc (stage 1 and stage 2), each run under 40 minutes
  (split with `-p`/`--targets`), see CLAUDE.md rules 13, 15, 16.
- `cargo xtask gen --check`, `cargo fmt --all --check`, `python tools/release_info.py --check`.
- macOS is verified only by CI: look at the `macos-arm64` job before pressing publish.
- Never claim "FIPS validated" (CLAUDE.md rule 10).

## Undo

- Wrong GitHub release: delete the release and its tag `v<version>` in the web UI, fix, publish again by hand.
- PyPI cannot reuse a version: a bad upload must be yanked and the next version published.
