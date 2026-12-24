# ORIGIN: slip39

- Upstream: crates.io `slip39-core` =0.1.5 (https://github.com/ironbirdlabs/slip39-core, tag v0.1.5 = 2f5c30ce94d04be3c341054ca4e18cac4cc50dcf), a Rust implementation of SLIP-0039
- Licence: Apache-2.0 (crate); wordlist and test vectors inside it are MIT, SatoshiLabs (see NOTICE)
- Used verbatim as a pinned dependency; nothing of it is copied or edited here. `#![forbid(unsafe_code)]` upstream.
- Spec: https://github.com/satoshilabs/slips/blob/master/slip-0039.md
- Reference implementation used for the vectors: https://github.com/trezor/python-shamir-mnemonic (MIT)
- Maintenance: young crate (first release 2026), single maintainer; tested upstream against the Python reference. Tier: candidate.
