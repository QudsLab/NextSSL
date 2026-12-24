/* NextSSL compat: only what the unused bit stream functions of cipher.c need. */
#pragma once
#include <stdint.h>
#include <stdbool.h>
typedef struct { uint8_t *buffer; uint8_t numbits, position; } BitstreamIn_t;
typedef struct { uint8_t *buffer; uint8_t numbits, position; } BitstreamOut_t;
#define bitsLeft(s) ((s)->numbits - (s)->position)
#define headBit(s) ((bool)((s)->buffer[(s)->position >> 3] >> (7 - ((s)->position++ & 7)) & 1))
#define pushBit(s, b) ((void)((s)->buffer[(s)->position >> 3] |= (uint8_t)((b) << (7 - ((s)->position & 7))), (s)->position++))
