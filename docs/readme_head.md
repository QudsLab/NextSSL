<div align="center">
  <p>
    <a href="#which-library"><img src="assets/nextssl_wordmark.svg" width="250" alt="NextSSL: Next Superset Security Library" /></a>
    <a href="#which-library"><img src="assets/commonssl_wordmark.svg" width="250" alt="CommonSSL: Common Standard Security Library" /></a>
    <a href="#which-library"><img src="assets/tinyssl_wordmark.svg" width="250" alt="TinySSL: Tiny Super Secure Layer" /></a>
  </p>
  <h1>NextSSL</h1>
  <p><b>An open, programmable archive of cryptographic algorithms, post-quantum first.</b></p>
  <p><sub>This repository builds three libraries: NextSSL (every algorithm), CommonSSL (the standard set and TLS 1.3) and TinySSL (the smallest).</sub></p>
  <p>
    <a href="https://github.com/QudsLab/NextSSL/actions/workflows/ci.yml"><img src="https://github.com/QudsLab/NextSSL/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
    <a href="https://www.bestpractices.dev/projects/18641"><img src="https://www.bestpractices.dev/projects/18641/badge" alt="OpenSSF Best Practices" /></a>
    <a href="https://github.com/QudsLab/NextSSL/releases/latest"><img src="https://img.shields.io/github/v/release/QudsLab/NextSSL?label=release" alt="latest release" /></a>
    <a href="docs/KNOWN_ISSUES.md"><img src="https://img.shields.io/badge/status-early%20development-orange" alt="early development" /></a>
    <a href="#release-files"><img src="https://img.shields.io/badge/platforms-linux%20%7C%20windows%20%7C%20macos%20%7C%20wasm-blue" alt="platforms" /></a>
  </p>
  <p>
    <a href="docs/algorithms/README.md"><img src="https://img.shields.io/badge/in%20the%20library-{library}-2ea043" alt="{library} algorithms in the library" /></a>
    <a href="docs/PLANNED.md"><img src="https://img.shields.io/badge/planned-{planned}-6e7681" alt="{planned} planned algorithms" /></a>
  </p>
</div>

**{library} algorithms** you can call today, taken from trustworthy upstreams, copied verbatim and pinned to a commit,
behind one safe Rust shell and reachable by name from any language that can call a C ABI. **{planned} more are planned**
and listed by name below: {total} together.

> [!WARNING]
> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.

## Install

<p align="center"><a href="docs/install/python.md"><img src="assets/commonssl_wordmark.svg" width="260" alt="CommonSSL" /></a></p>

**Start with CommonSSL**: the standard algorithms most applications need, post-quantum first, and TLS 1.3. Pick your
language for the exact command of each library (CommonSSL, NextSSL with every algorithm, TinySSL the smallest):

{logo_row}

<a id="which-library"></a>

| | Algorithms | TLS 1.3 | For |
|---|---|---|---|
| <a href="https://pypi.org/project/commonssl/"><img src="assets/commonssl_logo.svg" width="24" alt="" /></a> **CommonSSL** | {commonssl}: the standard set, post-quantum first [![profile](https://img.shields.io/badge/list-commonssl.toml-257de0)](profiles/commonssl.toml) | yes | most applications |
| <a href="https://github.com/QudsLab/NextSSL/releases/latest"><img src="assets/nextssl_logo.svg" width="24" alt="" /></a> **NextSSL** | {library}: everything | yes, every profile | research, migration, interoperability with old formats |
| <a href="https://pypi.org/project/tinyssl/"><img src="assets/tinyssl_logo.svg" width="24" alt="" /></a> **TinySSL** | {tinyssl}: a small subset with a strict NIST category 5 core [![profile](https://img.shields.io/badge/list-tinyssl.toml-257de0)](profiles/tinyssl.toml) | yes | embedded, small binaries |

[![CommonSSL on PyPI](https://img.shields.io/pypi/v/commonssl?label=CommonSSL&logo=pypi&logoColor=white)](https://pypi.org/project/commonssl/)
[![TinySSL on PyPI](https://img.shields.io/pypi/v/tinyssl?label=TinySSL&logo=pypi&logoColor=white)](https://pypi.org/project/tinyssl/)
[![NextSSL on PyPI](https://img.shields.io/pypi/v/nextssl?label=NextSSL&logo=pypi&logoColor=white)](https://pypi.org/project/nextssl/)
[![release archives](https://img.shields.io/badge/C%2C%20C%2B%2B-release%20archives-2ea043?logo=github&logoColor=white)](https://github.com/QudsLab/NextSSL/releases)

CommonSSL and TinySSL have their own package for every language, with the library inside, and release archives. The install page
of your language has the command; its badge shows the version the registry serves today.

## Quick start

```python
import commonssl as nx                       # same calls in the nextssl and tinyssl packages

digest = nx.hash("sha3-512", b"abc")                         # 64 raw bytes
label = nx.hash_label(b"abc")                                 # "nxh1:sha3-512:b751850b..." names its algorithm
assert nx.hash_label_verify(label, b"abc")                    # still works when the recommended hash changes

pk, sk = nx.call("kem_keygen", "ml-kem-1024", None)           # post-quantum key exchange
ct, ss = nx.call("kem_encaps", "ml-kem-1024", None, pk)
pk2, sk2 = nx.call("sign_keygen", "ml-dsa-87", None)          # post-quantum signature
sig = nx.call("sign_detached", "ml-dsa-87", None, sk2, b"message", b"")[0]
```

Every C function is reachable by name, in every language: `call("<function without nextssl_>", ...)`. Signing many
messages with one key: `signer_new`, `signer_sign`, `signer_free` (the key is prepared once).
Legacy, broken and research algorithms (MD5, round-1 candidates, ...) need the `root_*` calls and the NextSSL library.

`hash_label` and `default_algorithm` are new in 0.0.4.

Guides, with complete examples:

[![guide C ABI](https://img.shields.io/badge/guide-C%20ABI-00599C?logo=c&logoColor=white)](docs/bindings/c-abi.md)
[![guide Rust](https://img.shields.io/badge/guide-Rust-CE412B?logo=rust&logoColor=white)](docs/bindings/rust.md)
[![guide Python](https://img.shields.io/badge/guide-Python-3776AB?logo=python&logoColor=white)](docs/bindings/python.md)
[![guide JavaScript](https://img.shields.io/badge/guide-JavaScript-B8A000?logo=javascript&logoColor=white)](docs/bindings/js.md)
[![guide Java](https://img.shields.io/badge/guide-Java-4E7896?logo=openjdk&logoColor=white)](docs/bindings/java.md)
[![guide PHP](https://img.shields.io/badge/guide-PHP-777BB4?logo=php&logoColor=white)](docs/bindings/php.md)
[![guide Swift](https://img.shields.io/badge/guide-Swift-F05138?logo=swift&logoColor=white)](docs/bindings/swift.md)
[![source all bindings](https://img.shields.io/badge/source-all%20bindings-6e7681?logo=github&logoColor=white)](bindings)

[![docs tiers features security](https://img.shields.io/badge/docs-tiers%20features%20security-257de0)](docs/README-full.md)
[![docs profiles](https://img.shields.io/badge/docs-profiles-257de0)](docs/PROFILES.md)
[![docs licenses](https://img.shields.io/badge/docs-licenses-257de0)](docs/LICENSING.md)
[![docs upstream changes](https://img.shields.io/badge/docs-upstream%20changes-257de0)](docs/UPSTREAM_CHANGES.md)

## How the profiles work

Same source, same functions, three selections. A **profile** decides what is compiled in, which implementation runs and
what is recommended.

| Part | What is in it | CommonSSL | TinySSL |
|---|---|---:|---:|
| **core** | published standards, at least NIST category 3 against a quantum computer, vectors replayed | {commonssl_core} | {tinyssl_core} |
| of which **strict** | category 5 only, authenticated encryption only | {commonssl_strict} | {tinyssl_core} |
| **compat** | classical and smaller algorithms, to talk to existing systems | {commonssl_compat} | {tinyssl_compat} |
| **Total** | | **{commonssl}** | **{tinyssl}** |

- **Recommended algorithms**, in every library: `sha3-512`, `xchacha20-poly1305`, `ml-kem-1024`, `ml-dsa-87`, `argon2id`.
- **Results that name their algorithm.** Hash labels and password hashes carry it, so a later recommendation does not
  break what you stored.
- **An algorithm that is not in the library is an error**, never a silent replacement.

[![docs profiles](https://img.shields.io/badge/docs-profiles%20and%20labels-257de0)](docs/PROFILES.md)

## Sizes

{sizes}

<sub>**package**: what the package manager downloads on Windows x64 (apt: amd64); C and C++ use the
[release files](#release-files). **binary**: the unpacked shared library for the system of the logo (Windows x64; Linux x64 for
Elixir and apt); the link downloads its release archive. CommonSSL and TinySSL packages carry the binary inside, a NextSSL
package downloads its binary on first use.</sub>

## Speed against OpenSSL

{speed}

<sub>{speed_summary} The charts show operations where it is ahead. Measured the way `openssl speed` measures (same
operation, message size, key setup and timing, one thread) on one machine: {bench_machine}.</sub>

[![why it is faster](https://img.shields.io/badge/why-it%20is%20faster-257de0)](docs/WHY_FASTER.md)
[![all numbers](https://img.shields.io/badge/all%20numbers-slower%20ones%20too-6e7681)](docs/bench.md)
[![the benchmark](https://img.shields.io/badge/run%20it-tools%2Fbench-6e7681)](tools/bench)

**The NextSSL package is small, its library is not.** On first use it downloads the [release file](#release-files) of
your platform (all {library_main} algorithms that are not GPL/LGPL), checks its SHA-256, keeps the library in a cache and calls it from there.
JavaScript is different: it loads one small WebAssembly module per algorithm, which you serve with your app.

## apt

x64 and arm64. `nextssl` needs glibc 2.34 (Debian 12, Ubuntu 22.04 or newer), `nextssl-copyleft` glibc 2.38 (Debian 13,
Ubuntu 24.04 or newer); CI installs both on Ubuntu 26.04 (x64, arm64) and Debian 13 in every release. The repository is part of every GitHub release and is signed; `apt upgrade`
follows new releases. `nextssl-copyleft` has the GPL/LGPL algorithms too and replaces `nextssl`.

```sh
curl -fsSL https://github.com/QudsLab/NextSSL/releases/latest/download/nextssl-archive-keyring.gpg | sudo tee /usr/share/keyrings/nextssl.gpg > /dev/null
echo "deb [signed-by=/usr/share/keyrings/nextssl.gpg] https://github.com/QudsLab/NextSSL/releases/latest/download ./" | sudo tee /etc/apt/sources.list.d/nextssl.list
sudo apt update && sudo apt install nextssl
```

It installs `libnextssl_ffi.so` and `nextssl.h`: `cc app.c -lnextssl_ffi`.

The same repository also has `commonssl` and `tinyssl` (`sudo apt install commonssl`). They can be installed
next to `nextssl`: each keeps its header in its own directory, `cc app.c -I/usr/include/commonssl -lcommonssl`.

## Release files

{files}

## Why NextSSL

- **Breadth.** Post-quantum KEMs and signatures next to the classical ones, plus AEADs, hashes, ciphers, MACs, KDFs,
  password hashes, PAKEs and more: the full list is below.
- **Nothing hand-written.** Cryptographic cores are upstream code, unchanged except for documented portability
  patches ([docs/UPSTREAM_CHANGES.md](docs/UPSTREAM_CHANGES.md)). NextSSL's own code is the Rust shell, glue and tooling.
- **Safe by default.** All untrusted input (lengths, parameters, encodings) is validated in Rust; every error is
  explicit. Only `safe`/`standard` tiers are on the default API; legacy, broken and research algorithms need the
  `nextssl_root` API.
- **Tested.** Published test vectors are replayed where they exist ({kat} algorithms; {independent} of them against
  vectors made independently of the code: NIST ACVP/CAVP, the standard, an RFC, Wycheproof). Every algorithm gets
  round-trip, tamper and size checks and sanitizer builds, in CI on Linux, Windows, macOS and WASM. CommonSSL and
  TinySSL are also checked for secret-dependent branches ([docs/CONSTANT_TIME.md](docs/CONSTANT_TIME.md)).
- **Clear licenses for products.** CommonSSL and TinySSL contain only code with a recorded license. NextSSL also holds
  1,786 algorithms whose upstream states no license. They are a research archive, outside the project's open-source
  scope: [docs/LICENSING.md](docs/LICENSING.md#scope-what-the-project-offers-as-open-source).
  Planning a copy or a fork, by hand or with an AI tool? Read [TRADEMARKS.md](TRADEMARKS.md) first.
- **Open about how it is built.** Governance, decisions and the use of AI tools are written down:
  [GOVERNANCE.md](GOVERNANCE.md), [docs/DECISIONS.md](docs/DECISIONS.md), [docs/AI_ASSISTANCE.md](docs/AI_ASSISTANCE.md).

## Algorithms
