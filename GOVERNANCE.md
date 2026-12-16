# Governance

## Who decides

NextSSL, CommonSSL and TinySSL are maintained by QudsLab. Today the project has one maintainer, Ahmad Yousuf
([@0xAhmadYousuf](https://github.com/0xAhmadYousuf)), who makes the final decision on scope, releases, license and
security. Decisions that affect users are recorded in [docs/DECISIONS.md](docs/DECISIONS.md).

The project wants more maintainers. Anyone who has had several pull requests merged, and has reviewed others' work,
may be asked to become a maintainer with commit rights. Maintainers are listed in this file.

| Maintainer | Area | Since |
|---|---|---|
| Ahmad Yousuf | everything | 2026 |

## How changes are made

- Every change goes through the rules in [CONTRIBUTING.md](CONTRIBUTING.md): upstream cryptographic code is copied
  verbatim and pinned, never hand-written; an algorithm counts as done only when its tests pass.
- Work happens on the `dev` branch. `main` receives it when continuous integration is green on every platform.
- Releases of the three libraries always share one version number and are published together
  ([docs/RELEASING.md](docs/RELEASING.md)). A security fix may be released to the registries that work at once,
  without waiting for every language package (see [SECURITY.md](SECURITY.md)).

## Compatibility promise

Before 1.0 the API may change, and every change is listed in the release notes. From 1.0 on, nothing is removed or
renamed within a major version; a deprecated function keeps working for at least two minor releases.

## Use of AI tools

Much of the project's own code (the Rust shell, glue, build scripts and tooling) is written with AI assistance under
fixed rules. See [docs/AI_ASSISTANCE.md](docs/AI_ASSISTANCE.md).

## Security

Vulnerabilities are reported privately, as described in [SECURITY.md](SECURITY.md).

## Conduct

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Names

The names and logos of NextSSL, CommonSSL and TinySSL are covered by [TRADEMARKS.md](TRADEMARKS.md).
