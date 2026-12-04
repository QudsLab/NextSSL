/* ours, NOT upstream: force-included before every source of this crate.
 * Myasnikow's sources use Borland calling-convention decorations and assume a 32-bit `unsigned long int`.
 * The standard headers come first; then `__stdcall`/`__export` are removed and `long` is removed so that
 * `unsigned long int` reads `unsigned int` (32 bit on every supported target). shim.c undefines them after its includes. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#define __stdcall
#define __export
#define long
