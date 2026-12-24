# Origin

- Protocol code: the crates `cggmp24` 0.7.0 (with `cggmp24-keygen`, `key-share`, `paillier-zk`, `fast-paillier`,
  `round-based`) from crates.io; repository https://github.com/LFDT-Lockness/cggmp21.
- `test-data/pregenerated_primes.json` and the licenses: from that repository, commit
  7c7d49888a11f5e2ea7fd4df13a0c4793d30160a. The primes are public test values, used by the unit test only.
- License: MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`)
- Dependency note: `k256` 0.13 pulls `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387).
