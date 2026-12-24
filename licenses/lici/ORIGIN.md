# lici: verbatim upstream

- Upstream: https://github.com/SrinjaySarkar/Lici-Cipher
- Commit: d0004528ff4746b97174ec4cb514e5556eb3ebaa
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `lici_for_LPC2148.c` -> `lici_for_LPC2148.c`, `LiCi_Encryption_Decryption.c` -> `LiCi_Encryption_Decryption.c`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: LiCi (2017), 64-bit block, 128-bit key, 31 rounds. Spec: https://doi.org/10.1109/ICEI.2017.57
- Byte order: big-endian 32-bit words, data[0] and k[1] first
- The two upstream files differ in the first round key; lici_for_LPC2148.c is used (the other one writes past the end of its round key array). No published vector was found.
