# Registry setup (NextSSL, CommonSSL, TinySSL)

State: 2026-12-12. Every package is published from GitHub Actions (jobs `publish-*` of `.github/workflows/ci.yml`, environment
`release`), never from a PC. Where the registry supports OIDC trusted publishing, no secret is stored at all; where
it does not, the token lives only in the GitHub `release` environment secrets of QudsLab/NextSSL.

Names: NextSSL = Next Superset Security Library, CommonSSL = Common Standard Security Library,
TinySSL = Tiny Super Secure Layer (owner decision 2026-12-10).

## What is done

| Registry | Account | Namespace / packages | Publishing | State |
|---|---|---|---|---|
| JSR | GitHub login (Ahmad Yousuf) | scope `@qudslab`: `nextssl`, `commonssl`, `tinyssl` created, descriptions set | OIDC, linked to QudsLab/NextSSL | ready, no secret needed |
| Maven Central | 0xahmadyousuf (Sonatype) | namespace `io.github.qudslab` **verified** | user token + signing key (secrets), job publish-maven | 0.0.2 published 2026-12-12 through the website (signed bundle, key 973F258C53F757BFC3095D3222616042A8DF61AD, private part not kept); later releases from CI need the secrets |
| npm | user `qudslab` | `nextssl` (unscoped, free) | first version by hand (web login), then OIDC (job publish-npm) | 0.0.2 published by hand 2026-12-12; trusted publisher (QudsLab/NextSSL, ci.yml, env `release`) works: 0.0.2-ci.1 (tag `next`) published from CI 2026-12-12 (run 48973858190) |
| PyPI | QudsLab | `nextssl`, `commonssl`, `tinyssl` (0.0.0.dev1, ours) | OIDC: QudsLab/NextSSL, ci.yml, env `release` | ready, no secret needed |
| Packagist | 0xAhmadYousuf | `qudslab/nextssl` (free) | from the mirror repo QudsLab/nextssl-php (bindings/php), tag per release; workflow `sync` of the mirror copies the newest release once a day (no Packagist hook yet: without one Packagist crawls only now and then) | 0.0.2 submitted 2026-12-12 |
| Go | none needed | `github.com/QudsLab/NextSSL/bindings/go` | tag `bindings/go/v<version>` (job publish-go) | automatic |
| RubyGems | QudsLab (account id 258022) | `nextssl` | OIDC trusted publisher, job publish-rubygems | 0.0.2 published 2026-12-12 from CI (run 48992890696); later releases are automatic |
| Hex | qudslab@proton.me | `nextssl` (free) | API key (secret), job publish-hex; OIDC possible after the first release | package tested; the account needs two-factor authentication, then a key, and Hex holds the release until the owner approves it under Staged releases |
| LuaRocks | 0xAhmadYousuf | `nextssl` (free) | API key (secret), job publish-luarocks | 0.0.2 published 2026-12-12 through the website; later releases from CI need the secret |
| crates.io | 0xAhmadYousuf | `nextssl` | secret `RUST_TOKEN` (scope publish-new only, no expiry) for the first publish, then OIDC, job publish-crates | 0.0.2 published 2026-12-12 from CI (run 48994206300; loads the prebuilt library, not the source crates). Open before the next release: set the trusted publisher on the crate and delete `RUST_TOKEN`, otherwise the job uses that token, which may not publish new versions, and fails |
| NuGet | **not opened** (Claude may not register it): the signed-in Microsoft account has no NuGet account | `NextSSL` (free) | OIDC (job publish-nuget, runs once repo variable `NUGET_USER` is set) | owner: register, add a trusted-publishing policy for QudsLab/NextSSL ci.yml env `release`, set `NUGET_USER` |
| pub.dev | Google account | `nextssl` (free) | first publish by hand, then OIDC from a tag (publish-dart.yml) | 0.0.2 published by hand 2026-12-12; next: enable automated publishing on the package admin page (see publish-dart.yml) |

A public repo QudsLab/62elm6nfxu was created only to verify the Maven namespace; it can be deleted
(`gh auth refresh -s delete_repo`, then `gh repo delete QudsLab/62elm6nfxu`).

## What only the owner can do (passwords and tokens are never typed by Claude)

1. crates.io, Hex, LuaRocks, Maven Central: create a token on each site, then run
   `powershell -ExecutionPolicy Bypass -File bindings\publish-setup.ps1`. It asks for each token, stores it as a secret
   of the `release` environment, creates the Maven signing key, and adds the registry to the repository variable
   `PUBLISH_TO` (names: rubygems maven crates hex luarocks pub.dev). A registry that is not in `PUBLISH_TO` is skipped;
   one that is there and publishes nothing fails the job.
2. RubyGems: done (trusted publisher for `QudsLab/NextSSL`, workflow `ci.yml`, environment `release`).
3. NuGet: register at https://www.nuget.org (Microsoft account), then Account > Trusted Publishing: repository owner
   `QudsLab`, repository `NextSSL`, workflow `ci.yml`, environment `release`; then set the repository variable
   `NUGET_USER` to the nuget.org user name.

## Release 0.0.2 scope

- GitHub release: 12 archives (5 platforms x main/copyleft, wasm, wasm-algos with one module per algorithm).
- PyPI `nextssl` (job publish-pypi): a small pure-Python wheel; on first use it downloads the native library of
  the same release for the platform from the GitHub release, checks the SHA-256 built into the wheel, caches it
  and calls the C ABI with ctypes (tools/pypi_pkg.py). Native wheels follow once PyPI raises the per-file limit
  (the library is 85-105 MB compressed per platform; PyPI's default is 100 MB).
- JSR `@qudslab/nextssl` (job publish-jsr): the JS/TS loader, types and the per-algorithm module index with
  SHA-256; the modules themselves come from the wasm-algos archive (tools/jsr_pkg.py).
- npm `nextssl`: the same files as the JSR package.
- Go `github.com/QudsLab/NextSSL/bindings/go` (no cgo), PHP `qudslab/nextssl` (FFI), .NET `NextSSL`: generic call
  into the C ABI; each downloads the native library of its release and checks it against SHA256SUMS. Tested by
  `.github/workflows/bindings.yml` on Linux, Windows and macOS.
- Ruby, Java, Rust, Dart, Elixir (Linux, macOS) and Lua: written and tested against 0.0.2 (bindings.yml run
  48978147395, every language on every system). Java, Dart, Lua, Ruby and Rust 0.0.2 are published and were installed from their registries in
  CI (runs 48983216973, 48983725084, 48993009736 and 48994308294); Elixir is not published yet. Once its credential is there, a registry gets the
  released version without a new release: run ci.yml on main with `only` = `packages`.
