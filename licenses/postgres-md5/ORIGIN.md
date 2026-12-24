# ORIGIN: postgres-md5

- repository: https://github.com/postgres/postgres
- commit: 74523aec0df9fa0bbe53d421fa5d56ea7fda0cf7 (REL_17_STABLE head when fetched)
- license: PostgreSQL License (COPYRIGHT; the files carry "Portions Copyright (c) 1996-2024 PostgreSQL Global Development
  Group" and md5.c/md5_int.h the KAME/WIDE BSD-3-Clause notice)
- files (byte-identical): src/common/md5_common.c, src/common/md5.c, src/common/md5_int.h, src/include/common/md5.h,
  src/include/common/cryptohash.h, COPYRIGHT
- used: pg_md5_encrypt() (md5_common.c: "md5" + hex(MD5(password || user name))) over PostgreSQL's own MD5 (md5.c).
- not copied: src/common/cryptohash.c (it selects OpenSSL or md5.c and pulls in the SHA-1/SHA-2 backends); compat/
  cryptohash_md5.c is that selector reduced to MD5 over md5.c. compat/postgres.h and postgres_fe.h replace PostgreSQL's
  headers (types uint8/uint32/uint64, bool, _()). No MD5 is written here.
