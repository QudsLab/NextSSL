/* Generated shim (not crypto): calls the upstream PHC entry point and reports 0 on success. */
#include <stddef.h>
#include <stdint.h>

extern void PHS(void *out, size_t outlen, const void *in, size_t inlen, void *salt, size_t saltlen,
                unsigned int t_cost, unsigned int m_cost);

int nextssl__m3lcrypt__derive(const void *pw, size_t pwlen, const void *salt, size_t saltlen,
                            uint32_t t_cost, uint32_t m_cost, void *out, size_t outlen) {
    /* PHS returns nothing and writes `outlen` bytes; the glue validates every parameter before calling. */
    PHS(out, outlen, pw, pwlen, (void *)salt, saltlen, (unsigned int)t_cost, (unsigned int)m_cost);
    return 0;
}
