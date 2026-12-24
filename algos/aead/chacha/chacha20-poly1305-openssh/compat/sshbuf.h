/* NextSSL compat (ours): the two byte-order macros cipher-chachapoly.c takes from openssh-portable sshbuf.h
 * (commit c3fa29ef23ede2285d246ed95af9873b20e7d25f), copied verbatim; the buffer API itself is not needed. */
#ifndef NEXTSSL_OPENSSH_SSHBUF_H
#define NEXTSSL_OPENSSH_SSHBUF_H
#include <stdint.h>

#define PEEK_U32(p) \
	(((uint32_t)(((const u_char *)(p))[0]) << 24) | \
	 ((uint32_t)(((const u_char *)(p))[1]) << 16) | \
	 ((uint32_t)(((const u_char *)(p))[2]) << 8) | \
	  (uint32_t)(((const u_char *)(p))[3]))

#define POKE_U64(p, v) \
	do { \
		const uint64_t __v = (v); \
		((u_char *)(p))[0] = (__v >> 56) & 0xff; \
		((u_char *)(p))[1] = (__v >> 48) & 0xff; \
		((u_char *)(p))[2] = (__v >> 40) & 0xff; \
		((u_char *)(p))[3] = (__v >> 32) & 0xff; \
		((u_char *)(p))[4] = (__v >> 24) & 0xff; \
		((u_char *)(p))[5] = (__v >> 16) & 0xff; \
		((u_char *)(p))[6] = (__v >> 8) & 0xff; \
		((u_char *)(p))[7] = __v & 0xff; \
	} while (0)

#endif
