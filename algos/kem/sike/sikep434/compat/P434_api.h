/* NextSSL compat header (not upstream code): P434.c includes "P434_api.h", which SUPERCOP ships only in its
 * x86/amd64/mulx variant directories. In the arm (portable generic C) directory the same API text is api.h
 * (identical to x86/P434_api.h). This forwards to it. */
#include "api.h"
