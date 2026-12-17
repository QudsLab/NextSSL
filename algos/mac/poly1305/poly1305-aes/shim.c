/* NextSSL adapter (not upstream code): calls D. J. Bernstein's poly1305aes_53_authenticate / _verify.
   kr = k (AES key, 16 bytes) || r (16 bytes, already clamped: the glue rejects an unclamped r). */
#include "poly1305aes_53.h"

void ns_tag(unsigned char out[16], const unsigned char kr[32], const unsigned char n[16], const unsigned char *m,
            unsigned int l) {
    poly1305aes_53_authenticate(out, kr, n, m, l);
}

int ns_verify(const unsigned char a[16], const unsigned char kr[32], const unsigned char n[16], const unsigned char *m,
              unsigned int l) {
    return poly1305aes_53_verify(a, kr, n, m, l);
}
