# simon-32

- URL: https://github.com/inmcm/Simon_Speck_Ciphers
- Commit: 9eec98160fa27e73a6f3938c1af988caddb158a9
- License (SPDX): MIT (LICENSE.md copied verbatim as upstream/LICENSE)
- Language: C (GNU C, gnu17; clang-cl on MSVC targets)
- Retrieved: 2026-11-29 into D:\Dev\kat_work\dl4\gh\inmcm__Simon_Speck_Ciphers
- Files, copied byte-identical from C/ (sha256):
  - simon.c: 4c4e50c42d1fcb4cc4f4f5061b7b00efb0a5f7f4d3f126c78c674494a54d1633
  - simon.h: 07cafbadd10eccb5b2b7b9a884f26f60fce7a3bfb6d2fcfee1f078f2ca1fd571
  - cipher_constants.h: ea6ee4cfbef7062a4adef8b531b37c5b768b63daa99822a86d4938fd991a785f
  - LICENSE.md: 9075b578e8f2a5c76634d5bab379751a9a8888830a1542a5359276f295018b90
- Wired: only Simon_Init for cfg_64_32 (Simon32/64) plus Simon_Encrypt/Simon_Decrypt via shim.c (ours). The other block sizes of this library are NOT reachable: their 48 and 96 bit paths read bitfield structs at unaligned offsets and the 64/128 bit paths cast an unaligned key schedule to uint64_t*, which the sanitizer layer rejects. See algo.toml.
