/* Generated shim (not crypto): runs the upstream raw hash pf_hashpass (64-byte HMAC-SHA-512 digest) and copies `outlen` bytes of it. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern void pf_hashpass(const void *salt_r, const size_t salt_sz, const uint8_t cost_t, const uint8_t cost_m, const void *key_r, const size_t key_sz, uint8_t *out);

int nextssl__pufferfish2__derive(const void *pw, size_t pwlen, const void *salt, size_t saltlen,
                            uint32_t t_cost, uint32_t m_cost, void *out, size_t outlen) {
    uint8_t buf[64];
    volatile uint8_t *w = buf;
    size_t i;
    if (outlen == 0 || outlen > sizeof buf || t_cost > 255u || m_cost > 255u) return -1;
    pf_hashpass(salt, saltlen, (uint8_t)t_cost, (uint8_t)m_cost, pw, pwlen, buf);
    memcpy(out, buf, outlen);
    for (i = 0; i < sizeof buf; i++) w[i] = 0;
    return 0;
}
