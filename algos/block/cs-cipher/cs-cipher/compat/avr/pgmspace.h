/* NextSSL compat for avr-libc <avr/pgmspace.h>: flash reads are plain memory reads. */
#ifndef NSL_PGM_H
#define NSL_PGM_H
#include <stdint.h>
#define PROGMEM
#define PSTR(s) (s)
#define pgm_read_byte(p) (*(const uint8_t *)(p))
#define pgm_read_word(p) (*(const uint16_t *)(p))
#define pgm_read_dword(p) (*(const uint32_t *)(p))
#define memxor_P memxor
#endif
