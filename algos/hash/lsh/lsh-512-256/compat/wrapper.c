/* NextSSL wrapper (not upstream code): one-shot LSH-512-256 through the verbatim KISA reference.
 * Same shape as SUPERCOP's ref/wrapper.c, only the algorithm type constant differs. */
#include "lsh.h"
#include "lsh-impl.h"

int crypto_hash(
  unsigned char *out,
  const unsigned char *in,
  unsigned long long inlen)
{
  return lsh512_digest(LSH_TYPE_512_256,in,8*inlen,out);
}
