/* NextSSL compat (not upstream code): dsaa.c needs only the C headers it includes through libdect.h. */
#include <string.h>

/* Algorithm id of libdect's netlink header; dsaa.c only stores it in its descriptor. */
#define DECT_AUTH_DSAA		1
