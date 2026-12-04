# speck-32

- URL: https://github.com/inmcm/Simon_Speck_Ciphers
- Commit: 9eec98160fa27e73a6f3938c1af988caddb158a9
- License (SPDX): MIT (LICENSE.md copied verbatim as upstream/LICENSE)
- Language: C (GNU C, gnu17; clang-cl on MSVC targets)
- Retrieved: 2026-11-29 into D:\Dev\kat_work\dl4\gh\inmcm__Simon_Speck_Ciphers
- Files, copied byte-identical from C/ (sha256):
  - speck.c: 767276ee57fec4c521e1f0d85ee46c020dd2697488b08cc7a8a0fdfa25b99ce4
  - speck.h: bf8466ea2d29e6948190d4d7b365be736687f283aefd1f82aab520a5e044160b
  - cipher_constants.h: ea6ee4cfbef7062a4adef8b531b37c5b768b63daa99822a86d4938fd991a785f
  - LICENSE.md: 9075b578e8f2a5c76634d5bab379751a9a8888830a1542a5359276f295018b90
- Wired: only Speck_Init for cfg_64_32 (Speck32/64) plus Speck_Encrypt/Speck_Decrypt via shim.c (ours). The other block sizes of this library are NOT reachable: their 48 and 96 bit paths read bitfield structs at unaligned offsets and the 64/128 bit paths cast an unaligned key schedule to uint64_t*, which the sanitizer layer rejects. See algo.toml.
