# Registry setup (NextSSL, CommonSSL, TinySSL)

State: 2026-12-16. Every package is published from GitHub Actions (jobs `publish-*` of `.github/workflows/ci.yml`, environment
`release`), never from a PC. Where the registry supports OIDC trusted publishing, no secret is stored at all; where
it does not, the token lives only in the GitHub `release` environment secrets of QudsLab/NextSSL.

Names: NextSSL = Next Superset Security Library, CommonSSL = Common Standard Security Library,
TinySSL = Tiny Super Secure Layer (owner decision 2026-12-10).

## What is done

| Registry | Account | Namespace / packages | Publishing | State |
|---|---|---|---|---|
| JSR | GitHub login (Ahmad Yousuf) | scope `@qudslab`: `nextssl`, `commonssl`, `tinyssl` created, descriptions set | OIDC, linked to QudsLab/NextSSL | 0.0.3 published from CI (run 49044188359), no secret needed |
| Maven Central | 0xahmadyousuf (Sonatype) | namespace `io.github.qudslab` **verified** | user token + signing key (secrets), job publish-maven | 0.0.2 published 2026-12-12 through the website (signed bundle, key 973F258C53F757BFC3095D3222616042A8DF61AD, private part not kept); `tinyssl` and `commonssl` 0.0.3 published from CI (run 49867473780, job publish-products-maven). nextssl 0.0.3 published from CI (run 49054151211, key 8369F225037DB306886555DF7694A595A5951423; the job puts the public key on the key servers) |
| npm | user `qudslab` | `nextssl` (unscoped, free) | first version by hand (web login), then OIDC (job publish-npm) | 0.0.2 published by hand 2026-12-12; trusted publisher (QudsLab/NextSSL, ci.yml, env `release`): tested with the version 0.0.2-ci.1 (tag `next`) on 2026-12-12; 0.0.3 published from CI (run 49044188359) |
| PyPI | QudsLab | `nextssl`, `commonssl`, `tinyssl` | OIDC: QudsLab/NextSSL, ci.yml, env `release` | nextssl 0.0.3 published from CI (run 49044188359), no secret needed; commonssl and tinyssl 0.0.2 (platform wheels that carry the library) from CI run 49596273580 (job publish-products-pypi) |
| Packagist | 0xAhmadYousuf | `qudslab/nextssl` (free) | from the mirror repo QudsLab/nextssl-php (bindings/php), tag per release; workflow `sync` of the mirror copies the newest release once a day (no Packagist hook yet: without one Packagist crawls only now and then) | 0.0.2 submitted 2026-12-12, 0.0.3 there since 2026-12-13 |
| Go | none needed | `github.com/QudsLab/NextSSL/bindings/go` | tag `bindings/go/v<version>` (job publish-go) | automatic |
| RubyGems | QudsLab (account id 258022) | `nextssl` | OIDC trusted publisher, job publish-rubygems | 0.0.2 published 2026-12-12 from CI (run 48992890696), 0.0.3 (run 49044188359) |
| Hex | qudslab | `nextssl` | API key (repo secret `HEX_API_KEY`, no expiry), job publish-hex | 0.0.2 published 2026-12-12 from CI (run 49011646904). Every release is staged: the job is green, but the version is public only after the owner approves it under https://hex.pm/dashboard/staged-releases within 7 days. 0.0.3 is staged since 2026-12-13 (run 49044188359) |
| LuaRocks | 0xAhmadYousuf | `nextssl` (free) | API key (secret), job publish-luarocks | 0.0.2 published 2026-12-12 and 0.0.3 published 2026-12-13, both through the website; the secret exists since 2026-12-13 and every publish run checks it, so the next release comes from CI |
| crates.io | 0xAhmadYousuf | `nextssl` | OIDC trusted publisher (`QudsLab/NextSSL`, `ci.yml`, environment `release`), job publish-crates | 0.0.2 published 2026-12-12 from CI (run 48994206300, with a token that is deleted since; the package loads the prebuilt library, not the source crates). 0.0.3 published without a token (run 49044188359) |
| NuGet | QudsLab | `NextSSL` | OIDC trusted-publishing policy for NextSSL*, CommonSSL*, TinySSL* (`ci.yml`, environment `release`), repo variable `NUGET_USER`, job publish-nuget | 0.0.2 published 2026-12-12 from CI (run 49013871562), 0.0.3 (run 49044188359); `TinySSL` and `CommonSSL` 0.0.3 (run 49867473780, job publish-products-nuget) |
| apt | none (files of the GitHub release) | `nextssl`, `nextssl-copyleft` (amd64, arm64) | signed with `MAVEN_GPG_KEY`, job publish-apt (tools/apt_repo.sh), installed and called by job apt-test on Ubuntu x64, Ubuntu arm64 and Debian 13 | 0.0.3 published 2026-12-13 (run 49058021046) |
| pub.dev | Google account | `nextssl` (free) | first publish by hand, then OIDC from a tag (publish-dart.yml) | 0.0.2 published by hand 2026-12-12; automated publishing enabled 2026-12-13; 0.0.3 published from CI (run 49053003289), no secret needed |

A public repo QudsLab/62elm6nfxu was created only to verify the Maven namespace; it can be deleted
(`gh auth refresh -s delete_repo`, then `gh repo delete QudsLab/62elm6nfxu`).

## What only the owner can do (passwords and tokens are never typed by Claude)

1. LuaRocks and Maven Central: done (secrets of the environment `release`). When a token expires: delete its secret
   (Maven: `MAVEN_GPG_KEY`; it also signs the apt repository, so after a new key apt users fetch the keyring again,
   README "apt"), create a new token on the site and run
   `powershell -ExecutionPolicy Bypass -File bindings\publish-setup.ps1`, which asks only for what is missing.
   `PUBLISH_TO` names the registries that are on (rubygems maven crates hex luarocks pub.dev apt). A run with `publish` =
   `yes` stops in its first step when a registry or its secret is missing; a run with `only` = `packages` publishes to
   the registries that `PUBLISH_TO` names.
2. RubyGems and crates.io: done (trusted publisher for `QudsLab/NextSSL`, workflow `ci.yml`, environment `release`).
3. NuGet: done (policy above). Hex: done; only the approval of each staged release stays by hand.
4. Repo secret `RUST_KEY` (crates.io: commonssl*, tinyssl*, nextssl*; no expiry) is for the first publish of CommonSSL and
   TinySSL; NextSSL itself does not use it.

## CommonSSL and TinySSL: first publish

The packages exist for every registry (tools/product_lang.py) and carry their library. ci.yml with `only` = `registries` builds
and tests them, and its job `publish / preflight` (tools/publish_preflight.py) says for each registry whether it is ready;
`only` = `registries-publish` publishes what is missing. `python tools/version_check.py --live` shows what is public.

| Registry | State | Before the first publish |
|---|---|---|
| JSR | ready | nothing: `@qudslab/commonssl` and `@qudslab/tinyssl` are linked to QudsLab/NextSSL (OIDC) |
| Go | ready | nothing: tag `<product>/v<version>` on a commit that holds only the module |
| crates.io | ready | nothing: secret `RUST_KEY`. 12 new crates; crates.io limits new names, the first run takes more than an hour |
| LuaRocks | ready | nothing: secret `LUAROCKS_API_KEY` |
| Hex | ready | nothing: secret `HEX_API_KEY`. Afterwards the owner approves each staged version within 7 days |
| apt | ready | nothing: job publish-apt adds the packages to the repository of the current release and signs it again |
| Packagist | owner | mirrors QudsLab/commonssl-php and QudsLab/tinyssl-php exist; submit both URLs once at <https://packagist.org/packages/submit>. They take each release by themselves (every six hours, or run `sync`) |
| npm | owner | secret `NPM_TOKEN` for the first version (`bindings/publish-setup.ps1` asks for it). Then, not before the next release: a trusted publisher per package (QudsLab/NextSSL, ci.yml, environment `release`, allow `npm publish`); npm drops one that has not published within 2 days. Delete the token afterwards |
| RubyGems | owner | a pending trusted publisher per gem at <https://rubygems.org/profile/oidc/pending_trusted_publishers> (QudsLab, NextSSL, ci.yml, environment `release`). It expires after 12 hours: add it right before the publish run |
| pub.dev | owner | `bindings/first-publish-dart.ps1` publishes the first version with the owner's Google sign-in and prints the settings for CI |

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
  48978147395, every language on every system). All of them and .NET are published and were installed from their registries in
  CI. A registry that is switched on later gets the
  released version without a new release: run ci.yml on main with `only` = `packages`.
