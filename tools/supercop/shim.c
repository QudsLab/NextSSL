/*
 * SUPERCOP's crypto_<op> calls on top of the NextSSL C ABI (tools/supercop_try.py), test only.
 * Compiled once per algorithm with -DNSL_ALG="<id>" and -DOP_<op>. Every input is copied first, so SUPERCOP's
 * overlap tests (output buffer = input buffer) never hand aliased buffers to the library.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nextssl.h"
#include "crypto_op.h"

static uint8_t *dup(const unsigned char *x, unsigned long long n)
{
  uint8_t *y = malloc(n ? n : 1);
  if (!y) abort();
  if (n) memcpy(y, x, n);
  return y;
}

static int rc(int32_t r, const char *what)
{
  if (r != 0) fprintf(stderr, "nextssl %s: error %d\n", what, (int) r);
  return r == 0 ? 0 : -1;
}

static struct nextssl_in in(const uint8_t *p, unsigned long long n)
{
  struct nextssl_in r = { p, (size_t) n };
  return r;
}

#ifdef OP_crypto_aead
int crypto_aead_encrypt(unsigned char *c, unsigned long long *clen, const unsigned char *m, unsigned long long mlen,
                        const unsigned char *ad, unsigned long long adlen, const unsigned char *nsec,
                        const unsigned char *npub, const unsigned char *k)
{
  uint8_t *mm = dup(m, mlen), *aa = dup(ad, adlen), *nn = dup(npub, crypto_aead_NPUBBYTES);
  uint8_t *kk = dup(k, crypto_aead_KEYBYTES), *ss = dup(nsec, crypto_aead_NSECBYTES);
  size_t cap = mlen + crypto_aead_NSECBYTES + crypto_aead_ABYTES;
  uint8_t *out = malloc(cap ? cap : 1);
  struct nextssl_in K = in(kk, crypto_aead_KEYBYTES), N = in(nn, crypto_aead_NPUBBYTES), A = in(aa, adlen),
                    M = in(mm, mlen), S = in(ss, crypto_aead_NSECBYTES);
  struct nextssl_out o = { out, cap, 0 };
  int32_t r = crypto_aead_NSECBYTES ? nextssl_root_aeadnsec_seal(NSL_ALG, "", &K, &N, &S, &A, &M, &o)
                                    : nextssl_root_aead_seal(NSL_ALG, "", &K, &N, &A, &M, &o);
  if (r == 0) { memcpy(c, out, o.len); *clen = o.len; }
  free(mm); free(aa); free(nn); free(kk); free(ss); free(out);
  return rc(r, "aead seal");
}

int crypto_aead_decrypt(unsigned char *m, unsigned long long *mlen, unsigned char *nsec, const unsigned char *c,
                        unsigned long long clen, const unsigned char *ad, unsigned long long adlen,
                        const unsigned char *npub, const unsigned char *k)
{
  uint8_t *cc = dup(c, clen), *aa = dup(ad, adlen), *nn = dup(npub, crypto_aead_NPUBBYTES);
  uint8_t *kk = dup(k, crypto_aead_KEYBYTES);
  uint8_t *out = malloc(clen ? clen : 1), *sout = malloc(crypto_aead_NSECBYTES + 1);
  struct nextssl_in K = in(kk, crypto_aead_KEYBYTES), N = in(nn, crypto_aead_NPUBBYTES), A = in(aa, adlen),
                    C = in(cc, clen);
  struct nextssl_out o = { out, clen, 0 }, so = { sout, crypto_aead_NSECBYTES, 0 };
  int32_t r = crypto_aead_NSECBYTES ? nextssl_root_aeadnsec_open(NSL_ALG, "", &K, &N, &A, &C, &o, &so)
                                    : nextssl_root_aead_open(NSL_ALG, "", &K, &N, &A, &C, &o);
  if (r == 0) {
    memcpy(m, out, o.len);
    *mlen = o.len;
    if (crypto_aead_NSECBYTES) memcpy(nsec, sout, so.len);
  }
  free(cc); free(aa); free(nn); free(kk); free(out); free(sout);
  return r == 0 ? 0 : -1; /* forgeries are expected to fail here */
}
#endif

#ifdef OP_crypto_hash
int crypto_hash(unsigned char *h, const unsigned char *m, unsigned long long mlen)
{
  uint8_t *mm = dup(m, mlen), out[crypto_hash_BYTES + 1];
  size_t len = 0;
  int32_t r = nextssl_root_hash(NSL_ALG, mm, (size_t) mlen, out, crypto_hash_BYTES, &len);
  free(mm);
  if (rc(r, "hash")) return -1;
  if (len != crypto_hash_BYTES) { fprintf(stderr, "nextssl hash: length %zu\n", len); return -1; }
  memcpy(h, out, len);
  return 0;
}
#endif

#ifdef OP_crypto_stream
int crypto_stream_xor(unsigned char *c, const unsigned char *m, unsigned long long mlen, const unsigned char *n,
                      const unsigned char *k)
{
  uint8_t *mm = dup(m, mlen), *nn = dup(n, crypto_stream_NONCEBYTES), *kk = dup(k, crypto_stream_KEYBYTES);
  uint8_t *out = malloc(mlen ? mlen : 1);
  struct nextssl_in K = in(kk, crypto_stream_KEYBYTES), N = in(nn, crypto_stream_NONCEBYTES), M = in(mm, mlen);
  struct nextssl_out o = { out, (size_t) mlen, 0 };
  int32_t r = nextssl_root_stream_apply(NSL_ALG, "", &K, &N, &M, &o);
  if (r == 0 && o.len == mlen) memcpy(c, out, mlen);
  free(mm); free(nn); free(kk); free(out);
  if (rc(r, "stream")) return -1;
  return o.len == mlen ? 0 : -1;
}

int crypto_stream(unsigned char *c, unsigned long long clen, const unsigned char *n, const unsigned char *k)
{
  uint8_t *zero = calloc(clen ? clen : 1, 1);
  int r = crypto_stream_xor(c, zero, clen, n, k);
  free(zero);
  return r;
}
#endif

#ifdef OP_crypto_auth
int crypto_auth(unsigned char *a, const unsigned char *m, unsigned long long mlen, const unsigned char *k)
{
  uint8_t *mm = dup(m, mlen), *kk = dup(k, crypto_auth_KEYBYTES), out[crypto_auth_BYTES + 1];
  struct nextssl_in K = in(kk, crypto_auth_KEYBYTES), M = in(mm, mlen);
  struct nextssl_out o = { out, crypto_auth_BYTES, 0 };
  int32_t r = nextssl_root_mac(NSL_ALG, "", &K, &M, crypto_auth_BYTES, &o);
  if (r == 0 && o.len == crypto_auth_BYTES) memcpy(a, out, o.len);
  free(mm); free(kk);
  if (rc(r, "mac")) return -1;
  return o.len == crypto_auth_BYTES ? 0 : -1;
}

int crypto_auth_verify(const unsigned char *a, const unsigned char *m, unsigned long long mlen,
                       const unsigned char *k)
{
  uint8_t *mm = dup(m, mlen), *kk = dup(k, crypto_auth_KEYBYTES), *aa = dup(a, crypto_auth_BYTES);
  struct nextssl_in K = in(kk, crypto_auth_KEYBYTES), M = in(mm, mlen), T = in(aa, crypto_auth_BYTES);
  int32_t r = nextssl_root_mac_verify(NSL_ALG, "", &K, &M, &T);
  free(mm); free(kk); free(aa);
  return r == 0 ? 0 : -1; /* forgeries are expected to fail here */
}
#endif
