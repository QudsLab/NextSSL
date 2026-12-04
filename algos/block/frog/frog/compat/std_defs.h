/* ours, NOT upstream: a reconstruction of the std_defs.h that Brian Gladman's 1999 AES-candidate sources include as
 * "../std_defs.h" (the header is not part of the funet package). Only types and the byte/rotate/swap helpers; no cipher logic.
 * The block is handled as four 32 bit words loaded little endian from the byte string (shim.c); a cipher that defines BYTE_SWAP
 * before including this header wants its words byte-reversed (big-endian input/output format), which io_swap provides. */
#pragma once
#include <stdint.h>
#include <string.h>

typedef uint8_t  u1byte;
typedef uint16_t u2byte;
typedef uint32_t u4byte;
typedef int8_t   s1byte;
typedef int16_t  s2byte;
typedef int32_t  s4byte;

#define rotr(x, n) (((x) >> ((int)(n))) | ((x) << (32 - (int)(n))))
#define rotl(x, n) (((x) << ((int)(n))) | ((x) >> (32 - (int)(n))))
#define byte(x, n) ((u1byte)((x) >> (8 * (n))))
#define bswap(x)   ((rotl((x), 8) & 0x00ff00ff) | (rotr((x), 8) & 0xff00ff00))

#ifdef BYTE_SWAP
#define io_swap(x) bswap(x)
#else
#define io_swap(x) (x)
#endif

/* Ours: the key/block transfer helpers frog.c calls (get_key, get_block, put_block). The funet package does not contain
 * them (they belong to Gladman's std_defs.h); the key and the block are byte strings, held as 32 bit words little endian
 * (see shim.c), so each helper copies the bytes of the words unchanged. */
static inline void ns_w2b(u1byte *d, const u4byte *w, unsigned n)
{   unsigned i;
    for (i = 0; i < n; ++i) { d[4 * i] = (u1byte)w[i]; d[4 * i + 1] = (u1byte)(w[i] >> 8); d[4 * i + 2] = (u1byte)(w[i] >> 16); d[4 * i + 3] = (u1byte)(w[i] >> 24); }
}
static inline void ns_b2w(u4byte *w, const u1byte *s, unsigned n)
{   unsigned i;
    for (i = 0; i < n; ++i) w[i] = (u4byte)s[4 * i] | ((u4byte)s[4 * i + 1] << 8) | ((u4byte)s[4 * i + 2] << 16) | ((u4byte)s[4 * i + 3] << 24);
}
#define get_key(kb, kl)  ns_w2b((kb), in_key, (kl) / 32)
#define get_block(x)     ns_w2b((x), in_blk, 4)
#define put_block(x)     ns_b2w(out_blk, (x), 4)

char **cipher_name(void);
u4byte *set_key(const u4byte in_key[], const u4byte key_len);
void encrypt(const u4byte in_blk[4], u4byte out_blk[4]);
void decrypt(const u4byte in_blk[4], u4byte out_blk[4]);
