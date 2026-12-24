/* n-hash: line-by-line C port of the C source in upstream/ (tier candidate), plus the NextSSL adapter (shim_run). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static uint8_t sbox(int x) { uint8_t v = (uint8_t)x; return (uint8_t)(v << 2 | v >> 6); }
static void compress(const uint8_t *X1, const uint8_t *X2, uint8_t *output) {
    uint8_t block[16], work[4], V = 0; int i, loop;
    for ( i = 0 ; i < 8 ; i++ )
     block[i] = X2[i] ^ X1[i+8] ^ 0xaa ;
    for ( i = 0 ; i < 8 ; i++ )
     block[i+8] = X2[i+8] ^ X1[i] ^ 0xaa ;
    for ( loop = 0 ; loop < 8 ; loop++ )
    {
     for ( i = 0 ; i < 4 ; i++ )
     work[i] = block[i] ^ X1[i] ;

     

     ++V ;
     work[3] ^= V ;
     work[1] ^= work[0] ;
     work[2] ^= work[3] ;
     work[1] = sbox( work[1] + work[2] + 1 ) ;
     work[2] = sbox( work[2] + work[1] ) ;
     work[0] = sbox( work[0] + work[1] ) ;
     work[3] = sbox( work[3] + work[2] + 1 ) ;

     for ( i = 0 ; i < 4 ; i++ )
     work[i] ^= block[i+4] ;
     for ( i = 0 ; i < 4 ; i++ )
     block[i+12] ^= work[i] ;
     for ( i = 0 ; i < 4 ; i++ )
     work[i] ^= X1[i+4] ;

     

     ++V ;
     work[3] ^= V ;
     work[1] ^= work[0] ;
     work[2] ^= work[3] ;
     work[1] = sbox( work[1] + work[2] + 1 ) ;
     work[2] = sbox( work[2] + work[1] ) ;
     work[0] = sbox( work[0] + work[1] ) ;
     work[3] = sbox( work[3] + work[2] + 1 ) ;

     for ( i = 0 ; i < 4 ; i++ )
     block[i+8] ^= work[i] ^ block[i] ;

     

     for ( i = 0 ; i < 4 ; i++ )
     work[i] = block[i+8] ^ X1[i+8] ;

     

     ++V ;
     work[3] ^= V ;
     work[1] ^= work[0] ;
     work[2] ^= work[3] ;
     work[1] = sbox( work[1] + work[2] + 1 ) ;
     work[2] = sbox( work[2] + work[1] ) ;
     work[0] = sbox( work[0] + work[1] ) ;
     work[3] = sbox( work[3] + work[2] + 1 ) ;

     for ( i = 0 ; i < 4 ; i++ )
     work[i] ^= block[i+12] ;
     for ( i = 0 ; i < 4 ; i++ )
     block[i+4] ^= work[i] ;
     for ( i = 0 ; i < 4 ; i++ )
     work[i] ^= X1[i+12] ;

     

     ++V ;
     work[3] ^= V ;
     work[1] ^= work[0] ;
     work[2] ^= work[3] ;
     work[1] = sbox( work[1] + work[2] + 1 ) ;
     work[2] = sbox( work[2] + work[1] ) ;
     work[0] = sbox( work[0] + work[1] ) ;
     work[3] = sbox( work[3] + work[2] + 1 ) ;

     for ( i = 0 ; i < 4 ; i++ )
     block[i] ^= work[i] ^ block[i+8] ;
    }

    for ( i = 0 ; i < 16 ; i++ )
     output[i] = block[i] ^ X1[i] ^ X2[i] ;
}

static int run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    (void)op; (void)k; (void)kl; (void)n; (void)nl; (void)a; (void)al; (void)ol;
    uint8_t h[16] = {0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x52, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25, 0x25}, y[16]; size_t p;
    if (il == 0 || il % 16 != 0) return 2;
    for (p = 0; p < il; p += 16) { compress(in + p, h, y); memcpy(h, y, 16); }
    memcpy(out, h, 16);
    return 0;
}

int shim_run(int op, const uint8_t *k, size_t kl, const uint8_t *n, size_t nl, const uint8_t *a, size_t al, const uint8_t *in, size_t il, uint8_t *out, size_t ol) {
    return run(op, k, kl, n, nl, a, al, in, il, out, ol);
}
