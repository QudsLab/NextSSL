# Licensing: what ships where

NextSSL has two kinds of code, and they are licensed separately:

1. **NextSSL's own code**: the Rust crates, glue, build scripts, shims and tooling.
2. **Third-party algorithm code**: every upstream under `algos/*/*/*/upstream/`. Each one keeps its own license.
   Its SPDX id is in the algorithm's `algo.toml`, and its license files are in `licenses/` (`tools/licenses_gen.py`).

## NextSSL's own code: Apache-2.0

NextSSL's own code is open source under the [Apache License 2.0](../LICENSE) (decision of 2026-12-17,
[DECISIONS.md](DECISIONS.md)). You may use, copy, change and redistribute it, source and binaries, under the terms
of that license.

The license does not cover the names and logos. Changed cryptographic code can be unsafe, so a modified version must
not be published as NextSSL, CommonSSL or TinySSL: see [TRADEMARKS.md](../TRADEMARKS.md).

## Third-party code

The terms of a third-party license apply to that code only, and cannot be changed by NextSSL. This holds even for
code that NextSSL builds or patches for portability: the `upstream.patches` changes listed in
`docs/UPSTREAM_CHANGES.md` stay under the upstream's license.

| Group (registry, 4340 entries, 2026-12-25) | Count | Where it ships |
|---|---:|---|
| Known permissive or public-domain license | 2304 | main release library (`nextssl-ffi`, `--features all-heavy`), and CommonSSL/TinySSL where the profile lists them |
| No recorded license (`NOASSERTION`) | 1786 | main NextSSL release library only; **never in CommonSSL or TinySSL** (`cargo xtask gen` refuses it) |
| Copyleft (GPL, LGPL, AGPL; cargo feature `copyleft`) | 250 | not in the main library; separate archive `nextssl-<version>-<platform>-copyleft` (library built with `--features everything`, under the copyleft terms of what it holds) and their own per-algorithm wasm modules (see below) |
| **Sum** | **4340** | |

`NOASSERTION` means that no license statement was found for the code. `tools/license_scan.py` reads every source
file of those upstreams and records a license when every file states the same one ([LICENSE_SCAN.md](LICENSE_SCAN.md)
lists each remaining row and why). On 2026-12-17 it found the license of 253 rows; 108 of them carried a GPL grant and
moved to the copyleft archive. Code without a recorded license is all rights reserved by default, and NextSSL's
Apache-2.0 license does not change that. So the main NextSSL library as a whole is not free software: use it for
research and testing, and CommonSSL or TinySSL for products. Every algorithm in those two has a recorded license.

Every release also carries `nextssl-<version>-wasm-algos`: one WebAssembly module per registered algorithm (copyleft
ones included, each module holding only its own algorithm; `wasm-index.json` lists each module's
license). `tools/wasm_algos.py count` refuses a release that misses any algorithm.

`tools/release_count.py` checks on every release that each of the main-library ids is present in the release library, and
that the rows add up to the registry total. The 47 heavy algorithms (bulletproofs, hbs-lms, hpke, opaque-ke and rsa
families) are in the main library, the slow ones included.

## Copyleft algorithms

If GPL code were linked into the main library, the combined binary would have to be distributed under the GPL. That
in turn would require the corresponding source of the whole library to be offered under the GPL. To keep
NextSSL's own code usable under Apache-2.0 alone, copyleft code is never linked into the main library.

The plan, cheapest first:

1. **Permissive replacement.** For each copyleft algorithm, look for an equally trustworthy permissively licensed
   upstream (a reference implementation or a test-vector-checked port) and switch to it. The algorithm then moves
   into the main library.
2. **LGPL algorithms** go into a separate shared library, loaded at run time, that holds only LGPL code. The LGPL
   allows a non-LGPL program to use an LGPL library this way, as long as the library can be replaced by the user.
3. **GPL/AGPL algorithms** go into a separate helper program that the main library talks to over a pipe. The helper
   is distributed under the GPL together with its full source. The main library is a separate program and keeps
   its own terms.

A separate repository that only *builds* products (for example commonssl or tinyssl) from NextSSL's release binaries
does not change any of this. The license of each piece of code follows that code into every binary it is linked into.

This file explains the policy. It is not legal advice and it is not the license text.
