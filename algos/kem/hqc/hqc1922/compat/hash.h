/* NextSSL compat (not upstream): replaces lib/hash/hash.h of the HQC package, an OpenSSL SHA-512 wrapper.
 * sha512(out, in, len) now resolves to the verbatim PQClean sha2.c. */
#ifndef HASH_H
#define HASH_H

#include <stdint.h>
#include "sha2.h"

#endif
