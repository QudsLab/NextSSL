/* NextSSL compat (not upstream), wasm32 only. wasi <errno.h> has no ENODATA (only returned as an error code). */
#include <errno.h>
#ifndef ENODATA
#define ENODATA 61
#endif
