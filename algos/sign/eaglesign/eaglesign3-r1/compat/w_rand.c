/* NextSSL wrapper (not upstream code): the upstream's randombytes(uint8_t *, size_t) over the shim's. */
#include <stddef.h>
#include <stdint.h>
void ns_rb64(unsigned char *, unsigned long long);
void randombytes(uint8_t *out, size_t outlen) { ns_rb64(out, outlen); }
