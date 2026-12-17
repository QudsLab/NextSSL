# umac-128: OpenSSH portable umac.c (verbatim)

- Upstream: https://github.com/openssh/openssh-portable
- Commit: d76b2675116617394cd355a3437b4963a562b64d (tag V_9_9_P2)
- Files: umac.c, umac.h, rijndael.c, rijndael.h, umac128.c. Not modified. LICENSE is OpenSSH's LICENCE file.
- umac.c: Copyright (c) 1999-2006 Ted Krovetz, permission notice in the file header (RFC 4418 reference code).
- rijndael.c/h: public domain (Rijmen, Bosselaers, Barreto), per the file header.
- Built with UMAC_OUTPUT_LEN=16 (umac128.c defines it and renames the API to umac128_*), without WITH_OPENSSL, so umac.c uses rijndael.c for AES.
- ../compat/ is NextSSL portability code, not upstream: includes.h/xmalloc.h/misc.h stand in for OpenSSH internals; compat.c has explicit_bzero/freezero/xmalloc/xcalloc and a verbatim copy of misc.c's get_u32/get_u32_le/put_u32/put_u32_le.
- Every global is renamed `nextssl__umac_128__*` by build.rs.
