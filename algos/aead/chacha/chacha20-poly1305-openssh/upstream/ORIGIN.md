# ORIGIN: chacha20-poly1305-openssh

- repository: https://github.com/openssh/openssh-portable
- commit: c3fa29ef23ede2285d246ed95af9873b20e7d25f
- license: BSD-2-Clause (cipher-chachapoly.c, Damien Miller; openbsd-compat ISC/BSD), public domain (chacha.c after
  D. J. Bernstein's chacha-merged.c, poly1305.c after Andrew Moon's poly1305-donna); LICENSE = LICENCE of the tree.
- files: cipher-chachapoly.c, cipher-chachapoly.h, chacha.c, chacha.h, poly1305.c, poly1305.h, ssherr.h, openbsd-compat/explicit_bzero.c, openbsd-compat/timingsafe_bcmp.c, openbsd-compat/freezero.c; byte-identical.
- not copied: includes.h (config.h, defines.h and every platform header of OpenSSH), log.h, sshbuf.h and
  openbsd-compat/openssl-compat.h. compat/includes.h, compat/log.h and compat/openbsd-compat/openssl-compat.h are
  ours (standard headers, empty); compat/sshbuf.h holds sshbuf.h's PEEK_U32/POKE_U64 macros verbatim.
