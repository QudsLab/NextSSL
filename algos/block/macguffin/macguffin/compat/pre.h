/* ours, NOT upstream: force-included before every source of this crate.
 * The standard headers are pulled in first (the upstream sources include none: mcgsbox.c uses memcpy, via its SOLARIS2X
 * bcopy macro, which build.rs enables so that bcopy need not exist on the target). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
