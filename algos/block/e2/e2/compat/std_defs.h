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

#define rotr(x, n) (((u4byte)(x) >> ((int)(n))) | ((u4byte)(x) << (32 - (int)(n)))) /* u4byte: an int argument (e2 v_0) overflowed */
#define rotl(x, n) (((u4byte)(x) << ((int)(n))) | ((u4byte)(x) >> (32 - (int)(n))))
#define byte(x, n) ((u1byte)((x) >> (8 * (n))))
#define bswap(x)   ((rotl((x), 8) & 0x00ff00ff) | (rotr((x), 8) & 0xff00ff00))

#ifdef BYTE_SWAP
#define io_swap(x) bswap(x)
#else
#define io_swap(x) (x)
#endif

char **cipher_name(void);
u4byte *set_key(const u4byte in_key[], const u4byte key_len);
void encrypt(const u4byte in_blk[4], u4byte out_blk[4]);
void decrypt(const u4byte in_blk[4], u4byte out_blk[4]);
