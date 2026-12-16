# Licensing: what ships where

NextSSL has two kinds of code, and they are licensed separately:

1. **NextSSL's own code**: the Rust crates, glue, build scripts, shims and tooling.
2. **Third-party algorithm code**: every upstream under `algos/*/*/*/upstream/`. Each one keeps its own license.
   Its SPDX id is in the algorithm's `algo.toml`, and its license files are in `licenses/` (`tools/licenses_gen.py`).

## The owner's policy for NextSSL's own code

- **Binaries are free.** Anyone may use, redistribute and inspect the release libraries and modules.
- **Source code is open to read and verify, but not to copy.** The source is published so that anyone can check
  the cryptography. It may not be copied, or have its method taken, to build another library of the same kind.
  It may not be modified and redistributed as a derivative. The reason is safety: cryptographic code changed by
  people who do not know what they are changing is dangerous.

**Status:** `LICENSE` in the repository root is still Apache-2.0 (owner decision pending). Apache-2.0 *allows*
copying and modification, so it does not yet express the policy above. Until the owner adopts new license text,
Apache-2.0 is what legally applies to NextSSL's own code.

## Third-party code

The terms of a third-party license apply to that code only, and cannot be changed by NextSSL. This holds even for
code that NextSSL builds or patches for portability: the `upstream.patches` changes listed in
`docs/UPSTREAM_CHANGES.md` stay under the upstream's license.

| Group (registry, 3452 entries, 2026-12-17) | Count | Where it ships |
|---|---:|---|
| Known permissive or public-domain license | 1551 | main release library (`nextssl-ffi`, `--features all-heavy`), and CommonSSL/TinySSL where the profile lists them |
| No recorded license (`NOASSERTION`) | 1722 | main NextSSL release library only; **never in CommonSSL or TinySSL** (`cargo xtask gen` refuses it) |
| Copyleft (GPL, LGPL, AGPL; cargo feature `copyleft`) | 179 | not in the main library; separate archive `nextssl-<version>-<platform>-copyleft` (library built with `--features everything`, under the copyleft terms of what it holds) and their own per-algorithm wasm modules (see below) |
| **Sum** | **3452** | |

`NOASSERTION` means that no license statement was found for the code. `tools/license_scan.py` reads every source
file of those upstreams and records a license when every file states the same one ([LICENSE_SCAN.md](LICENSE_SCAN.md)
lists each remaining row and why). On 2026-12-17 it found the license of 253 rows; 108 of them carried a GPL grant and
moved to the copyleft archive. Code without a recorded license is all rights reserved by default: use NextSSL's main
library for research and testing, and CommonSSL or TinySSL for products.

Every release also carries `nextssl-<version>-wasm-algos`: one WebAssembly module per registered algorithm (all
3452, copyleft ones included, each module holding only its own algorithm; `wasm-index.json` lists each module's
license). `tools/wasm_algos.py count` refuses a release that misses any algorithm.

`tools/release_count.py` checks on every release that each of the main-library ids is present in the release library, and
that the rows add up to the registry total. The 47 heavy algorithms (bulletproofs, hbs-lms, hpke, opaque-ke and rsa
families) are in the main library, the slow ones included.

## Copyleft algorithms

If GPL code were linked into the main library, the combined binary would have to be distributed under the GPL. That
in turn would require the corresponding source of the whole library to be offered under the GPL. To keep NextSSL's
own code under the owner's terms, copyleft code is never linked into the main library.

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

Known open item: `gls254` (SUPERCOP `crypto_dh/gls254`) is GPL-3.0-or-later (its `LICENSE.txt` and file headers), but
`algo.toml` records it as NOASSERTION with `copyleft = false`. Correcting it changes the registry `Cargo.toml`, which
means a full re-test, so it is batched with the other license corrections from the open license audit.

This file explains the policy. It is not legal advice and it is not the license text.
