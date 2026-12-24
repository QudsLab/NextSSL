#pragma once
#include <stdint.h>
static inline uint8_t nsl_rev8(uint8_t b) { b = (uint8_t)((b & 0xF0) >> 4 | (b & 0x0F) << 4); b = (uint8_t)((b & 0xCC) >> 2 | (b & 0x33) << 2); return (uint8_t)((b & 0xAA) >> 1 | (b & 0x55) << 1); }
#define reverse_arraybytes(a, n) do { for (size_t i_ = 0; i_ < (size_t)(n); i_++) (a)[i_] = nsl_rev8((a)[i_]); } while (0)
#define PrintAndLogEx(...) ((void)0)
