/* NextSSL shim (not crypto): runs the coreutils stream function over the caller's bytes; result big-endian. */
#include <config.h>
#include "system.h"
#include "sum.h"

int shim_sum(const unsigned char *data, size_t len, unsigned char *out) {
    ns_stream s;
    int sum = 0;
    intmax_t total = 0;
    s.p = data;
    s.left = len;
    if (sysv_sum_stream(&s, &sum, &total) != 0 || (uintmax_t)total != (uintmax_t)len) return -1;
    out[0] = (unsigned char)((unsigned)sum >> 8);
    out[1] = (unsigned char)sum;
    return 0;
}
