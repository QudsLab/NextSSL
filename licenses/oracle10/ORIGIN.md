# ORIGIN: oracle10

- repository: https://github.com/openwall/john (John the Ripper, bleeding-jumbo)
- commit: 0ec9c550f2e443d200e31ee00134af332e40e733
- license: John the Ripper's own licence (doc/LICENSE, GPL-2.0-or-later with an OpenSSL linking exception; "many components
  are available under more relaxed terms as specified in the corresponding source files"). The plugin headers read:
  "released to the general public ... Redistribution and use in source and binary forms, with or without modification, are
  permitted" (oracle11: Copyright (c) 2008 Alexandre Hamelin, no separate terms; the project licence applies). Recorded as
  GPL-2.0-or-later, `copyleft = true`; the owner decides licence policy.
- files (byte-identical): src/oracle_fmt_plug.c, src/formats.h, src/common-get-hash.h,
  src/common-simd-setkey32.h, src/johnswap.h, doc/LICENSE
- used: the whole plugin (get_salt, set_salt, oracle_set_key, crypt_all) through shim.c; DES-CBC under the fixed key 0123456789ABCDEF, then under the first result as key.
- not copied: the rest of John the Ripper (params.h, misc.h, common.h, options.h, unicode.h, memory.h, sha.h, arch.h,
  simd-intrinsics.h, omp_autotune.h and the support code behind them: misc.c, memory.c, formats.c, unicode.c).
  compat/ has small replacements with the same names (compat/jtr_compat.c: ASCII-only case mapping and UTF-16 widening,
  calloc-based memory, the fmt_default_* stubs); the build is scalar (no SIMD_COEF_32), so every plugin takes its plain
  SHA-1 / DES path. SHA-1 and DES are not written here: they come from nextssl-ossl-min (verbatim OpenSSL).
- limitation: passwords (and user names) are ASCII only; the plugins' codepage/UTF-8 paths are not built.
