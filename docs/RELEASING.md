# Releasing NextSSL (owner decision 2026-12-03)

Nothing is published by a push. A release happens only when the owner starts it by hand.
This file is hand-written (not generated).

## What runs on its own

| Trigger | What happens | Publishes anything? |
|---|---|---|
| push to `main` | workflow `ci`: guard, 5 platform chains, docker layers, wasm release build | No |
| pull request | same checks | No |
| tag `pypi-reserve*` | workflow `pypi-reserve` | PyPI (see below), only if you push that tag |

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

## PyPI (`nextssl`, `commonssl`, `tinyssl`, early test releases under `packaging/pypi/`)

Workflow `pypi-reserve` uploads only in one of two cases:
- you push a tag named `pypi-reserve<anything>`, or
- you start it by hand (Actions -> `pypi-reserve` -> Run workflow) and type `publish` in `confirm`.

Versions already on PyPI are skipped. The token is the repository secret `PYPI_API_TOKEN`.

Extra safety (done by the owner in the GitHub web UI, not by code): Settings -> Environments -> create
`pypi`, add yourself under "Required reviewers", move `PYPI_API_TOKEN` into that environment, then add
`environment: pypi` to the `publish` job. After that every upload also waits for your click.

## Checklist before a real release

- `python tools/fasttest.py` clean on linux, wasm and msvc (stage 1 and stage 2), each run under 40 minutes
  (split with `-p`/`--targets`), see CLAUDE.md rules 13, 15, 16.
- `cargo xtask gen --check`, `cargo fmt --all --check`, `python tools/release_info.py --check`.
- macOS is verified only by CI: look at the `macos-arm64` job before pressing publish.
- Never claim "FIPS validated" (CLAUDE.md rule 10).

## Undo

- Wrong GitHub release: delete the release and its tag `v<version>` in the web UI, fix, publish again by hand.
- PyPI cannot reuse a version: a bad upload must be yanked and the next version published.
