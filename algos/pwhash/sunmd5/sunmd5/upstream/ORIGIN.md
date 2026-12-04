# ORIGIN: sunmd5

- package: libxcrypt (Sun MD5 crypt, `$md5`: lib/crypt-sunmd5.c by Zack Weinberg, 2018, with Solar Designer's public-domain lib/alg-md5.c)
- repository: https://github.com/besser82/libxcrypt
- commit: 174c24d6e87aeae631bc0a7bb1ba983cf8def4de
- copied verbatim: lib/{crypt-sunmd5.c, alg-md5.c, alg-md5.h}
- license: LGPL-2.1-or-later per the package (COPYING.LIB, verbatim). crypt-sunmd5.c bears a BSD-style notice and alg-md5.c is public domain; the package-level license is LGPL, so `copyleft = true`.
- crypt-port.h (libxcrypt's configuration header) is replaced by compat/crypt-port.h (NextSSL glue: standard includes, INCLUDE_* switches, ARG_UNUSED, the ascii64/itoa64 alphabet)
