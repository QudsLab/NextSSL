# ORIGIN: ms-chapv2

- repository: https://w1.fi/cgit/hostap (git://w1.fi/hostap.git)
- commit: 0c4d1511cd249a69b014b09d231fd88449dd6a27
- license: BSD-3-Clause (LICENSE = COPYING; README states the terms)
- files: src/utils/build_config.h, src/utils/common.h, src/utils/os.h, src/utils/wpa_debug.h, src/utils/wpabuf.h, src/crypto/crypto.h, src/crypto/md5.h, src/crypto/ms_funcs.c, src/crypto/ms_funcs.h, src/crypto/md4-internal.c, src/crypto/des-internal.c, src/crypto/des_i.h, src/crypto/rc4.c, src/crypto/sha1-internal.c, src/crypto/sha1.h, src/crypto/sha1_i.h; byte-identical.
- not copied: src/utils/includes.h (replaced by compat/includes.h, which keeps the standard C headers and drops the
  socket/POSIX ones), src/utils/common.c (compat/forced_memzero.c holds its forced_memzero() verbatim) and
  src/utils/os_unix.c (compat/os_random.c: an os_get_random() that refuses, for the unused password-change path).
