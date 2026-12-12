# Registry setup (NextSSL, CommonSSL, TinySSL)

State: 2026-12-10. Every package is published from GitHub Actions (jobs `publish-*` of `.github/workflows/ci.yml`, environment
`release`), never from a PC. Where the registry supports OIDC trusted publishing, no secret is stored at all; where
it does not, the token lives only in the GitHub `release` environment secrets of QudsLab/NextSSL.

Names: NextSSL = Next Superset Security Library, CommonSSL = Common Standard Security Library,
TinySSL = Tiny Super Secure Layer (owner decision 2026-12-10).

## What is done

| Registry | Account | Namespace / packages | Publishing | State |
|---|---|---|---|---|
| JSR | GitHub login (Ahmad Yousuf) | scope `@qudslab`: `nextssl`, `commonssl`, `tinyssl` created, descriptions set | OIDC, linked to QudsLab/NextSSL | ready, no secret needed |
| Maven Central | 0xahmadyousuf (Sonatype) | namespace `io.github.qudslab` **verified** | user token (secret) | needs token secret |
| npm | user `qudslab` | `nextssl` (unscoped, free) | first version by hand (web login), then OIDC (job publish-npm) | 0.0.2 published by hand 2026-12-12; trusted publisher (QudsLab/NextSSL, ci.yml, env `release`) saved 2026-12-12, pending validation: npm wants one publish from CI before 2026-12-14 12:22 UTC |
| PyPI | QudsLab | `nextssl`, `commonssl`, `tinyssl` (0.0.0.dev1, ours) | OIDC: QudsLab/NextSSL, ci.yml, env `release` | ready, no secret needed |
| Packagist | 0xAhmadYousuf | `qudslab/nextssl` (free) | from the mirror repo QudsLab/nextssl-php (bindings/php), tag per release (pushed by hand; no CI job and no Packagist hook yet) | 0.0.2 submitted 2026-12-12 |
| Go | none needed | `github.com/QudsLab/NextSSL/bindings/go` | tag `bindings/go/v<version>` (job publish-go) | automatic |
| RubyGems | logged in | `nextssl` (free) | OIDC pending publisher | owner must confirm password once |
| Hex | qudslab@proton.me | `nextssl` (free) | API key (secret) | later (Elixir binding) |
| LuaRocks | 0xAhmadYousuf | `nextssl` (free) | API key (secret) | later (Lua binding) |
| crates.io | 0xAhmadYousuf | `nextssl` (free) | token for the first publish, then OIDC | later (crate split, size limits) |
| NuGet | **not opened** (Claude may not register it): the signed-in Microsoft account has no NuGet account | `NextSSL` (free) | OIDC (job publish-nuget, runs once repo variable `NUGET_USER` is set) | owner: register, add a trusted-publishing policy for QudsLab/NextSSL ci.yml env `release`, set `NUGET_USER` |
| pub.dev | Google account | `nextssl` (free) | first publish by hand, then OIDC | later (Dart binding) |

A public repo QudsLab/62elm6nfxu was created only to verify the Maven namespace; it can be deleted
(`gh auth refresh -s delete_repo`, then `gh repo delete QudsLab/62elm6nfxu`).

## What only the owner can do (passwords and tokens are never typed by Claude)

1. Maven Central: https://central.sonatype.com/account > Generate User Token; secrets `MAVEN_USERNAME`,
   `MAVEN_PASSWORD` in the `release` environment.
2. RubyGems: https://rubygems.org/profile/oidc/pending_trusted_publishers/new (confirm password), gem `nextssl`,
   repository `QudsLab/NextSSL`, workflow `ci.yml`, environment `release`.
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
- Maven Central, RubyGems: after the owner steps above (Java and Ruby bindings not written yet).
