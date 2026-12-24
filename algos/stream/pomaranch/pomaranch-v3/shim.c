/* pomaranch-v3: line-by-line C port of the C++ source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define N 9    /* registers of the 128-bit version */
#define ST 108 /* steps after the IV was loaded */
static const u32 pi[N] = {0x090FD, 0x2A888, 0x168C2,
			 0x0D313, 0x06628, 0x2E037,
			 0x01CD1, 0x0A409, 0x0E088}; 

static const u8 S[512] = {
  0,0,0,127,64,85,127,54,96,18,42,57,63,83,91,51,112,17,73,38,21,103,92,49,95,
  122,105,113,45,104,25,61,120,107,8,112,100,89,19,39,74,102,115,41,110,80,88,
  119,47,62,61,15,52,29,56,88,22,16,52,26,12,125,94,93,124,75,53,14,4,77,120,84,
  114,2,44,112,73,9,19,19,101,121,115,21,57,5,20,115,55,72,104,14,108,63,59,
  116,87,121,31,89,94,80,7,91,90,98,14,33,92,84,44,72,75,82,72,82,90,85,13,48,
  70,97,62,34,47,24,46,108,126,91,101,76,26,69,71,119,66,30,38,95,60,97,106,117,
  57,82,65,78,86,78,56,82,100,111,4,34,73,65,9,51,50,94,124,87,57,72,10,77,92,
  54,2,64,74,78,121,48,27,56,100,18,52,98,7,51,54,84,31,94,93,31,122,12,43,29,
  60,70,79,5,108,110,111,76,40,121,3,39,45,68,45,14,113,13,71,117,16,120,46,
  63,42,1,22,80,100,76,37,44,105,13,36,2,41,21,109,125,106,71,70,122,88,23,35,
  84,48,87,95,12,81,7,87,81,12,30,23,105,54,3,127,1,109,42,114,36,102,39,77,34,
  98,79,99,117,123,81,97,86,79,51,83,77,111,33,30,125,48,59,53,33,58,123,28,22,
  41,27,96,4,39,19,43,115,103,10,28,16,105,126,50,114,55,32,66,69,17,41,36,37,
  96,43,68,66,89,49,25,55,111,11,62,61,107,67,28,37,36,28,69,95,102,3,46,60,
  27,17,1,109,96,29,37,112,103,68,60,40,24,62,13,59,92,11,114,24,9,79,26,29,113,
  106,3,127,25,32,27,88,42,5,15,123,47,116,46,40,15,25,61,34,6,83,85,2,78,73,
  30,68,35,107,103,45,66,26,118,122,119,67,55,44,38,9,20,102,124,32,65,101,83,
  10,86,74,98,5,22,110,7,123,56,75,6,63,35,120,58,90,8,97,124,81,23,119,31,49,
  85,58,64,126,11,49,104,118,50,80,38,69,18,4,86,8,52,90,6,117,18,89,65,76,20,
  74,10,21,118,93,126,23,53,113,35,67,99,110,125,116,108,99,11,33,17,8,106,53,
  24,50,43,20,47,59,6,99,104,93,67,71,107,16,40,101,70,118,15,58,75,32,116,109,
  91,64,1,0}; 

static const u8 G[32] = {0,1,0,1,0,1,0,0,1,0,0,1,1,0,1,1,1,0,1,0,0,1,1,1,0,1,1,0,1,0,0,0};

static const u8 F[128] = {0,1,1,1,1,0,0,1,0,1,1,0,1,0,0,1,1,0,0,0,0,0,0,1,0,1,1,1,1,1,0,0,
			 1,1,0,0,0,1,0,1,1,0,0,0,1,0,0,1,0,0,1,1,1,0,1,1,1,0,1,0,0,1,1,0,
			 1,0,1,0,1,1,0,0,0,0,1,1,0,0,1,0,0,1,1,0,1,1,1,0,0,1,0,0,0,1,1,1,
			 0,1,1,0,0,0,0,1,1,0,0,1,1,1,1,1,0,1,0,1,1,0,1,0,1,1,0,1,0,0,0,0};


static void state_upd(u32 *state, u32 F_mask, u32 fdk_mask, const u8 *wt_mod2)
{
	u32 ui1, ui2;

	ui1 = *state & fdk_mask;
	ui2 = *state & F_mask;
	*state <<= 1;
	if (wt_mod2[ui1 & 0x0000FF] ^ wt_mod2[(ui1 & 0x00FF00)>>8] ^ wt_mod2[(ui1 & 0xFF0000)>>16]) ++*state;
	*state ^= ui2;
}


static void SM_state_upd(u32 *state, u32 F_mask, u32 fdk_mask, u8 JC, const u8 *wt_mod2)
{
	u32 ui1, ui2;

	ui1 = *state & fdk_mask;
	ui2 = *state & F_mask;
	*state <<= 1;
	if (wt_mod2[ui1 & 0x0000FF] ^ wt_mod2[(ui1 & 0x00FF00)>>8] ^ wt_mod2[(ui1 & 0xFF0000)>>16] ^ JC) ++*state;
	*state ^= ui2;
}


static u16 KeyMap(u32 state, const u32 *tap_mask, u16 Key)
{
	u16 tmp16;

	tmp16 = ((state & tap_mask[0])>>2)^((state & tap_mask[1])>>1)^(state & tap_mask[2]);
	tmp16 ^= Key & 0x1FF;
	tmp16 = S[tmp16];
	tmp16 ^= (Key & 0xFE00)>>9;
	return(tmp16);
}
static const u32 F_mask[4] = {0x2EF02, 0x110FD, 0x0BF44, 0x340BB};
static const u32 tap_mask[6] = {0x700, 0x78, 0x3, 0x700, 0x40, 0x1F};
static const u32 fdk_mask[2] = {0x28084, 0x220A0};
#define out_mask 0x10000
#define maskN 0x1

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    u32 IV[N], state[N], i, j, ui1, b; u16 Key[N - 1]; u8 JC, keystr, par, inp, z, wt_mod2[256] = {0}; size_t q;
    (void)op; (void)a; (void)al; (void)kl; (void)nl; (void)ol;
    for (i = 0; i < N - 1; i++) Key[i] = (u16)(k[2 * i] << 8 | k[2 * i + 1]);
    /* 9 words of 18 bits = 162 bits, first bit = most significant; the last two bits are zero */
    for (i = 0; i < N; i++) { IV[i] = 0; for (j = 0; j < 18; j++) { b = 18 * i + j; IV[i] = IV[i] << 1 | (b < 160 ? (n[b / 8] >> (7 - b % 8)) & 1u : 0); } }
    for (i = 1; i < 129; i <<= 1) for (j = 0; j < i; ++j) wt_mod2[i + j] = 1 - wt_mod2[j];
    for (i = 0; i < N; ++i) state[i] = pi[i];
#define SM_STEP \
        JC = state[N - 1] & maskN; \
        for (j = 0, par = 0; j < N - 1; ++j, par ^= 1) { ui1 = KeyMap(state[j], tap_mask + 3 * par, Key[j]); SM_state_upd(&state[j], F_mask[2 * par], fdk_mask[par], JC, wt_mod2); JC = F[ui1]; } \
        SM_state_upd(&state[N - 1], F_mask[2 * par], fdk_mask[par], JC, wt_mod2);
    for (i = 0; i < 128; ++i) { SM_STEP }
    for (i = 0; i < N; ++i) state[i] ^= IV[i];
    for (i = 0; i < ST; ++i) { SM_STEP }
    for (i = 0; i < N; ++i) if (state[i] == 0) ++state[i];
    for (q = 0; q < 64 + 8 * il; ++q) { /* 64 blank steps, then the key stream */
        JC = 0; inp = 0;
        for (j = 0, par = 0; j < N - 1; ++j, par ^= 1) {
            inp = (u8)(inp << 1); if ((state[j] & out_mask) != 0) inp ^= 1;
            ui1 = KeyMap(state[j], tap_mask + 3 * par, Key[j]);
            state_upd(&state[j], F_mask[JC + 2 * par], fdk_mask[par], wt_mod2);
            JC ^= F[ui1];
        }
        keystr = wt_mod2[inp]; if ((state[N - 1] & out_mask) != 0) keystr ^= 1;
        state_upd(&state[N - 1], F_mask[JC + 2 * par], fdk_mask[par], wt_mod2);
        if (q >= 64) { size_t p = q - 64; z = p % 8 ? z : 0; z = (u8)(z << 1 | keystr); if (p % 8 == 7) out[p / 8] = in[p / 8] ^ z; }
    }
    wipe(state, sizeof state); wipe(Key, sizeof Key);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
