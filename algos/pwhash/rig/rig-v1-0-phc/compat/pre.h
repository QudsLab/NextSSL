/* ours, not upstream: force-included by build.rs in every crate; nothing to adapt for Rig v1.0. */
/* C sources only: upstream/BLAKE/blake2.h combines #pragma pack with aligned typedefs, which current
   compilers reject; the attribute carries no semantics for the portable C (same handling as lanarea). */
#ifndef __cplusplus
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define __attribute__(x)
#endif
