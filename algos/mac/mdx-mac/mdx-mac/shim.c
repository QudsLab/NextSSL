/* mdx-mac: line-by-line C port of the C++ source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

typedef uint32_t u32;
static u32 rotl(u32 x, unsigned s) { return x << s | x >> (32 - s); }
static u32 ld(const uint8_t *p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }
/* MD5MAC::T */
static const u32 T[12] = {0xac45ef97, 0xcd430f29, 0x551b7e45, 0x3411801c, 0x96ce77b1, 0x7c8e722e, 0x0aab5a5f, 0x18be4336, 0x21b4219d, 0x4db987bc, 0xbd279da2, 0xc3d75bc7};
static void Transform (uint32_t *digest, const uint32_t *X, const uint32_t *key)
{
// #define	F(x,y,z)	((x & y)  |  (~x & z))
#define F(x,y,z)    (z ^ (x & (y^z)))
// #define	G(x,y,z)	((x & z)  |  (y & ~z))
#define G(x,y,z)    (y ^ (z & (x^y)))
#define	H(x,y,z)	(x ^ y ^ z)
#define	I(x,y,z)	(y  ^  (x | ~z))

#define R0(a,b,c,d,k,s,t) { \
	a+=(k+t+ F((b),(c),(d)) + key[0]); \
	a = rotl((a), (unsigned int)(s)); \
	a+=b; };\

#define R1(a,b,c,d,k,s,t) { \
	a+=(k+t+ G((b),(c),(d)) + key[1]); \
	a = rotl((a), (unsigned int)(s)); \
	a+=b; };

#define R2(a,b,c,d,k,s,t) { \
	a+=(k+t+ H((b),(c),(d)) + key[2]); \
	a = rotl((a), (unsigned int)(s)); \
	a+=b; };

#define R3(a,b,c,d,k,s,t) { \
	a+=(k+t+ I((b),(c),(d)) + key[3]); \
	a = rotl((a), (unsigned int)(s)); \
	a+=b; };

	uint32_t A,B,C,D;

	A=digest[0];
	B=digest[1];
	C=digest[2];
	D=digest[3];

	/* Round 0 */
	R0(A,B,C,D,X[ 0], 7,0xd76aa478);
	R0(D,A,B,C,X[ 1],12,0xe8c7b756);
	R0(C,D,A,B,X[ 2],17,0x242070db);
	R0(B,C,D,A,X[ 3],22,0xc1bdceee);
	R0(A,B,C,D,X[ 4], 7,0xf57c0faf);
	R0(D,A,B,C,X[ 5],12,0x4787c62a);
	R0(C,D,A,B,X[ 6],17,0xa8304613);
	R0(B,C,D,A,X[ 7],22,0xfd469501);
	R0(A,B,C,D,X[ 8], 7,0x698098d8);
	R0(D,A,B,C,X[ 9],12,0x8b44f7af);
	R0(C,D,A,B,X[10],17,0xffff5bb1);
	R0(B,C,D,A,X[11],22,0x895cd7be);
	R0(A,B,C,D,X[12], 7,0x6b901122);
	R0(D,A,B,C,X[13],12,0xfd987193);
	R0(C,D,A,B,X[14],17,0xa679438e);
	R0(B,C,D,A,X[15],22,0x49b40821);
	/* Round 1 */
	R1(A,B,C,D,X[ 1], 5,0xf61e2562);
	R1(D,A,B,C,X[ 6], 9,0xc040b340);
	R1(C,D,A,B,X[11],14,0x265e5a51);
	R1(B,C,D,A,X[ 0],20,0xe9b6c7aa);
	R1(A,B,C,D,X[ 5], 5,0xd62f105d);
	R1(D,A,B,C,X[10], 9,0x02441453);
	R1(C,D,A,B,X[15],14,0xd8a1e681);
	R1(B,C,D,A,X[ 4],20,0xe7d3fbc8);
	R1(A,B,C,D,X[ 9], 5,0x21e1cde6);
	R1(D,A,B,C,X[14], 9,0xc33707d6);
	R1(C,D,A,B,X[ 3],14,0xf4d50d87);
	R1(B,C,D,A,X[ 8],20,0x455a14ed);
	R1(A,B,C,D,X[13], 5,0xa9e3e905);
	R1(D,A,B,C,X[ 2], 9,0xfcefa3f8);
	R1(C,D,A,B,X[ 7],14,0x676f02d9);
	R1(B,C,D,A,X[12],20,0x8d2a4c8a);
	/* Round 2 */
	R2(A,B,C,D,X[ 5], 4,0xfffa3942);
	R2(D,A,B,C,X[ 8],11,0x8771f681);
	R2(C,D,A,B,X[11],16,0x6d9d6122);
	R2(B,C,D,A,X[14],23,0xfde5380c);
	R2(A,B,C,D,X[ 1], 4,0xa4beea44);
	R2(D,A,B,C,X[ 4],11,0x4bdecfa9);
	R2(C,D,A,B,X[ 7],16,0xf6bb4b60);
	R2(B,C,D,A,X[10],23,0xbebfbc70);
	R2(A,B,C,D,X[13], 4,0x289b7ec6);
	R2(D,A,B,C,X[ 0],11,0xeaa127fa);
	R2(C,D,A,B,X[ 3],16,0xd4ef3085);
	R2(B,C,D,A,X[ 6],23,0x04881d05);
	R2(A,B,C,D,X[ 9], 4,0xd9d4d039);
	R2(D,A,B,C,X[12],11,0xe6db99e5);
	R2(C,D,A,B,X[15],16,0x1fa27cf8);
	R2(B,C,D,A,X[ 2],23,0xc4ac5665);
	/* Round 3 */
	R3(A,B,C,D,X[ 0], 6,0xf4292244);
	R3(D,A,B,C,X[ 7],10,0x432aff97);
	R3(C,D,A,B,X[14],15,0xab9423a7);
	R3(B,C,D,A,X[ 5],21,0xfc93a039);
	R3(A,B,C,D,X[12], 6,0x655b59c3);
	R3(D,A,B,C,X[ 3],10,0x8f0ccc92);
	R3(C,D,A,B,X[10],15,0xffeff47d);
	R3(B,C,D,A,X[ 1],21,0x85845dd1);
	R3(A,B,C,D,X[ 8], 6,0x6fa87e4f);
	R3(D,A,B,C,X[15],10,0xfe2ce6e0);
	R3(C,D,A,B,X[ 6],15,0xa3014314);
	R3(B,C,D,A,X[13],21,0x4e0811a1);
	R3(A,B,C,D,X[ 4], 6,0xf7537e82);
	R3(D,A,B,C,X[11],10,0xbd3af235);
	R3(C,D,A,B,X[ 2],15,0x2ad7d2bb);
	R3(B,C,D,A,X[ 9],21,0xeb86d391);

	digest[0]+=A;
	digest[1]+=B;
	digest[2]+=C;
	digest[3]+=D;
}
static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    static const u32 zeros[4] = {0, 0, 0, 0};
    u32 key[12], d[16], h[4];
    uint8_t last[128];
    size_t i, j, left, blocks;
    uint64_t bits = (uint64_t)il << 3;
    (void)op; (void)kl; (void)n; (void)nl; (void)a; (void)al;
    /* MD5MAC::MD5MAC: the three subkeys */
    for (i = 0; i < 3; i++) {
        key[4 * i] = 0x67452301; key[4 * i + 1] = 0xefcdab89; key[4 * i + 2] = 0x98badcfe; key[4 * i + 3] = 0x10325476;
        for (j = 0; j < 4; j++) d[j] = ld(k + 4 * j);
        for (j = 0; j < 3; j++) memcpy(d + 4 + 4 * j, T + ((i + j) % 3) * 4, 16);
        Transform(key + 4 * i, d, zeros);
        for (j = 0; j < 3; j++) memcpy(d + 4 * j, T + ((i + j) % 3) * 4, 16);
        for (j = 0; j < 4; j++) d[12 + j] = ld(k + 4 * j);
        Transform(key + 4 * i, d, zeros);
    }
    memcpy(h, key, 16);
    for (; il >= 64; il -= 64, in += 64) {
        for (j = 0; j < 16; j++) d[j] = ld(in + 4 * j);
        Transform(h, d, key + 4);
    }
    /* MD5MAC::Final: MD5 padding, then the block K2 || K2^T0 || K2^T1 || K2^T2 */
    left = il;
    memset(last, 0, sizeof last);
    if (left) memcpy(last, in, left);
    last[left] = 0x80;
    blocks = left >= 56 ? 2 : 1;
    for (j = 0; j < 8; j++) last[64 * blocks - 8 + j] = (uint8_t)(bits >> 8 * j);
    for (i = 0; i < blocks; i++) {
        for (j = 0; j < 16; j++) d[j] = ld(last + 64 * i + 4 * j);
        Transform(h, d, key + 4);
    }
    for (i = 0; i < 4; i++) d[i] = key[8 + i];
    for (i = 0; i < 12; i++) d[i + 4] = T[i] ^ key[8 + i % 4];
    Transform(h, d, key + 4);
    for (i = 0; i < ol; i++) out[i] = (uint8_t)(h[i / 4] >> 8 * (i % 4));
    wipe(key, sizeof key); wipe(d, sizeof d); wipe(last, sizeof last);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
