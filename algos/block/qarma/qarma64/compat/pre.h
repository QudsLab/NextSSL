/* ours, NOT upstream: force-included before every source of this crate. The upstream typedefs `key_t`, which POSIX <sys/types.h> also defines;
 * the standard headers are pulled in first, then the upstream name is moved aside. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/types.h>
#define key_t nextssl_qarma_key_t
