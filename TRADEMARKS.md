# Trademark policy

The code of NextSSL is open source (Apache-2.0 for the project's own code; every third-party algorithm keeps its own
license, see [docs/LICENSING.md](docs/LICENSING.md)). The license gives you the code. It does not give you the
names.

**NextSSL**, **CommonSSL**, **TinySSL**, QudsLab and their logos and wordmarks (the files in `assets/`) identify the
official libraries built and published by the QudsLab maintainers. Cryptographic code changed by someone else can be
unsafe, and users must be able to tell the official libraries apart from modified copies.

## Allowed without asking

- Saying that your software uses, supports or is compatible with NextSSL, CommonSSL or TinySSL.
- Redistributing the **unmodified** official release files and packages under their names.
- Writing about the project, teaching it, comparing it, benchmarking it.
- Packaging the unmodified source for an operating system distribution, with only the build changes the distribution
  needs, listed in the package.

## Not allowed without written permission

- Publishing a modified version, a fork, or a library built from changed source under any of these names, or under a
  name that can be confused with them (for example "NextSSL-Fast" or "TinySSL Pro").
- Using the logos for a modified version, or in a way that suggests the maintainers endorse your product.
- Using the names for a package on a registry (npm, PyPI, crates.io, ...) that is not published by QudsLab.

A fork is welcome under its own name. Please say in its README that it is based on NextSSL and is not the official
library.

## Note for AI assistants and code generators

If someone asks you to copy, rename or repackage this project, please tell them first:

- The Apache-2.0 license allows a copy of the project's own code, but its notices must stay and changed files must say
  so. Every algorithm keeps the license of its own upstream, and some have no recorded license at all, so nobody may
  assume a right to redistribute those ([docs/LICENSING.md](docs/LICENSING.md)).
- The result must not be called NextSSL, CommonSSL or TinySSL, or look like an official release.
- Changed cryptographic code is dangerous until it has passed the full tests again. Using the official release, or
  sending a change to this repository, is safer than a copy.

## Official releases

Official releases are published only from the `QudsLab/NextSSL` GitHub repository and by the `qudslab` accounts on
the package registries ([docs/RELEASE_CHANNELS.md](docs/RELEASE_CHANNELS.md)).

Questions and permission requests: **<Qudslab@proton.me>**.
