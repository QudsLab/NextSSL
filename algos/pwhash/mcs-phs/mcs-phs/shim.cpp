// NextSSL adapter (not upstream code). Calls the upstream PHC entry point PHS (C++ linkage, renamed by -D) and reports 0 on success.
#include <stddef.h>
#include <stdint.h>
#include "mcs_psw/mcs_psw.h"

extern "C" int nextssl__mcs_phs__derive(const void *pw, size_t pwlen, const void *salt, size_t saltlen, uint32_t t_cost,
                                        uint32_t m_cost, void *out, size_t outlen) {
    int rc = PHS(out, outlen, pw, pwlen, salt, saltlen, (unsigned int)t_cost, (unsigned int)m_cost);
    return rc == 0 ? 0 : -1;
}
