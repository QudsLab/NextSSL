# redoc-iii: verbatim upstream

- Upstream: https://github.com/ab300819/applied-cryptography
- Commit: 3fddc4cda2e1874e978608259034d36c60a4dbba
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `REDOC3` -> `REDOC3`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: REDOC III (Wood 1990), 64-bit block, variable key (128 bits here), 2 passes. Spec: https://patents.google.com/patent/US5003596A/en
- Byte order: bytes
- No published vector was found.
