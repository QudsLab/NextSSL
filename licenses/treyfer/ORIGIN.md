# treyfer: verbatim upstream

- Upstream: https://github.com/leomil72/treyfer-lua
- Commit: 93cba3d5f92594f6ca312710529da75905972a29
- License: CC-BY-NC-SA-4.0: no license text in the upstream; recorded, not granted
- Files: `treyfer.lua` -> `treyfer.lua`, `sbox.lua` -> `sbox.lua`, `README.md` -> `README.md`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Treyfer (FSE 1997), 64-bit block, 64-bit key, 32 rounds. Spec: https://doi.org/10.1007/BFb0052346
- Byte order: the byte arrays are passed to the upstream functions as they are
- The paper leaves the S-box open; this is the S-box of the upstream. License: CC BY-NC-SA 4.0 or later as stated in the file headers (no separate license file). No published vector was found.
