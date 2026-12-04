/* NextSSL adapter (not upstream code): fill `len` bytes from the generator seeded with 16 bytes (two little-endian words,
 * s[0] first), output words little endian: the same byte stream as the Rust `fill_bytes` of crate xoroshiro128-plus.
 * The upstream state is a global, so the Rust glue serialises calls with a Mutex. State is wiped before return. */
#include <stdint.h>
#include <stddef.h>

extern uint64_t s[2];
uint64_t next(void);

int ns_fill(const unsigned char *seed, unsigned char *out, size_t len) {
    uint64_t a = 0, b = 0, x;
    size_t i, j;
    volatile uint64_t *w;
    for (i = 0; i < 8; i++) { a |= (uint64_t)seed[i] << (8 * i); b |= (uint64_t)seed[8 + i] << (8 * i); }
    s[0] = a; s[1] = b;
    for (i = 0; i < len; i += 8) {
        x = next();
        for (j = 0; j < 8 && i + j < len; j++) out[i + j] = (unsigned char)(x >> (8 * j));
    }
    w = s; w[0] = 0; w[1] = 0;
    return 0;
}
