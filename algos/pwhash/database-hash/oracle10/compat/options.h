/* NextSSL compat (not upstream): the one John the Ripper option the format plugins read. This build always runs the
   plugins in the plain single-byte (ISO-8859-1 / ENC_RAW) password mode; no target encoding is configurable. */
#ifndef NSL_JTR_OPTIONS_H
#define NSL_JTR_OPTIONS_H
#include "arch.h"
#define ENC_RAW 0
#define ISO_8859_1 1
#define UTF_8 2
struct nsl_options_main {
    int target_enc;
    int input_enc;
};
extern struct nsl_options_main nsl_options;
#define options nsl_options
#endif
