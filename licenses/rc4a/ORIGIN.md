# rc4a: upstream

- Upstream: https://github.com/slightlyskepticalpotat/rc4-variants
- Commit: 787f9946c4a5f6bcd97c07975fd9abfed049b964
- License: GPL-3.0-only (LICENSE in this folder)
- Files: `RC4.py` -> `RC4.py`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: RC4A (FSE 2004), key 1 to 256 bytes, no nonce. Spec: https://doi.org/10.1007/978-3-540-25937-4_16
- Byte order: the byte arrays are passed to the upstream functions as they are
- The paper leaves the derivation of the second key open; the rule of the upstream is kept. No published vector was found.
