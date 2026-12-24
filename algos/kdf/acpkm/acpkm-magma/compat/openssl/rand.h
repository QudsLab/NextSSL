/* NextSSL compat header (not upstream code): gost89.c includes <openssl/rand.h> only for RAND_priv_bytes inside
 * gost_key() and magma_key(), where it draws a key mask (a side-channel countermeasure: the mask is subtracted on
 * setup and added back on use, so the result never depends on it). This crate calls magma_key(): the mask is zero,
 * which gives exactly the unmasked key schedule; no OS randomness is drawn. */
#ifndef NS_COMPAT_OPENSSL_RAND_H
#define NS_COMPAT_OPENSSL_RAND_H
#include <stddef.h>
static int RAND_priv_bytes(unsigned char *buf, int num)
{
    int i;
    for (i = 0; i < num; i++) buf[i] = 0;
    return 0;
}
#endif
