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
| npm | user `qudslab` | `nextssl` (unscoped, free), user scope `@qudslab` | token for the first publish, then OIDC | needs token secret |
| PyPI | QudsLab | `nextssl`, `commonssl`, `tinyssl` (0.0.0.dev1, ours) | OIDC: QudsLab/NextSSL, ci.yml, env `release` | ready, no secret needed |
| Packagist | 0xAhmadYousuf | `qudslab/nextssl` (free) | GitHub hook | submit after composer.json lands |
| RubyGems | logged in | `nextssl` (free) | OIDC pending publisher | owner must confirm password once |
| Hex | qudslab@proton.me | `nextssl` (free) | API key (secret) | later (Elixir binding) |
| LuaRocks | 0xAhmadYousuf | `nextssl` (free) | API key (secret) | later (Lua binding) |
| crates.io | 0xAhmadYousuf | `nextssl` (free) | token for the first publish, then OIDC | later (crate split, size limits) |
| NuGet | **not opened**: the signed-in Microsoft account (Unkn0wn2603@hotmail.com) has no NuGet account | `NextSSL` (free) | OIDC trusted publishing | owner: sign in on nuget.org with the wanted Microsoft account |
| pub.dev | Google account | `nextssl` (free) | first publish by hand, then OIDC | later (Dart binding) |

A public repo QudsLab/62elm6nfxu was created only to verify the Maven namespace; it can be deleted
(`gh auth refresh -s delete_repo`, then `gh repo delete QudsLab/62elm6nfxu`).

## What only the owner can do (passwords and tokens are never typed by Claude)

1. npm: https://www.npmjs.com/settings/qudslab/tokens/granular-access-tokens/new , read and write, all packages,
   7 days; put it in GitHub: repo Settings > Environments > `release` > secret `NPM_TOKEN`.
2. Maven Central: https://central.sonatype.com/account > Generate User Token; secrets `MAVEN_USERNAME`,
   `MAVEN_PASSWORD` in the `release` environment.
3. RubyGems: https://rubygems.org/profile/oidc/pending_trusted_publishers/new (confirm password), gem `nextssl`,
   repository `QudsLab/NextSSL`, workflow `ci.yml`, environment `release`.
4. NuGet: sign in at https://www.nuget.org with the Microsoft account that should own the packages.

## Release 0.0.2 scope

- GitHub release: 12 archives (5 platforms x main/copyleft, wasm, wasm-algos with one module per algorithm).
- PyPI `nextssl` (job publish-pypi): a small pure-Python wheel; on first use it downloads the native library of
  the same release for the platform from the GitHub release, checks the SHA-256 built into the wheel, caches it
  and calls the C ABI with ctypes (tools/pypi_pkg.py). Native wheels follow once PyPI raises the per-file limit
  (the library is 85-105 MB compressed per platform; PyPI's default is 100 MB).
- JSR `@qudslab/nextssl` (job publish-jsr): the JS/TS loader, types and the per-algorithm module index with
  SHA-256; the modules themselves come from the wasm-algos archive (tools/jsr_pkg.py).
- npm, Maven Central, RubyGems, NuGet: after the owner steps above.
