/* NextSSL compat (not upstream code): the debug printer of intermediate values; the library prints nothing. */
#include <stdint.h>
void dump(uint8_t *x, int size, char *label) {
    (void)x;
    (void)size;
    (void)label;
}
