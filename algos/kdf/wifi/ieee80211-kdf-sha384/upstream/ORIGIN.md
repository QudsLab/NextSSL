# ORIGIN: ieee80211-kdf-sha384

- repository: https://w1.fi/cgit/hostap (git://w1.fi/hostap.git)
- commit: 0c4d1511cd249a69b014b09d231fd88449dd6a27
- license: BSD-3-Clause (LICENSE = COPYING; README states the terms)
- files: src/utils/build_config.h, src/utils/common.h, src/utils/os.h, src/utils/wpa_debug.h, src/utils/wpabuf.h, src/crypto/crypto.h, src/crypto/md5.h, src/crypto/sha384-prf.c, src/crypto/sha384.c, src/crypto/sha384-internal.c, src/crypto/sha512-internal.c, src/crypto/sha384.h, src/crypto/sha384_i.h, src/crypto/sha512_i.h; byte-identical.
- not copied: src/utils/includes.h (replaced by compat/includes.h, which keeps the standard C headers and drops the
  socket/POSIX ones) and src/utils/common.c (compat/forced_memzero.c holds its forced_memzero() verbatim).
