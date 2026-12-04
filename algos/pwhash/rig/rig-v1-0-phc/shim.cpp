// NextSSL adapter (not upstream code, not crypto): calls the upstream PHC entry point PHS() and reports 0 on success.
// Rig v1.0's PHS_FULL copies exactly 16 salt bytes whatever saltlen says, so the salt must be exactly 16 bytes (checked here
// and by the Rust glue); m_cost is bounded (the allocation is 120 bytes * 2^m_cost and the upstream does not check malloc).
#include <stddef.h>
#include <stdint.h>

int PHS(void *out, size_t outlen, const void *in, size_t inlen, const void *salt, size_t saltlen, unsigned int t_cost,
        unsigned int m_cost);

extern "C" int nextssl__rig_v1_0_phc__derive(const void *pw, size_t pwlen, const void *salt, size_t saltlen, uint32_t t_cost,
                                              uint32_t m_cost, void *out, size_t outlen) {
    if (saltlen != 16 || outlen < 1 || outlen > 64 || t_cost < 1 || m_cost < 1 || m_cost > 22) return -1;
    int rc = PHS(out, outlen, pw, pwlen, salt, saltlen, t_cost, m_cost);
    return rc == 0 ? 0 : -1;
}
