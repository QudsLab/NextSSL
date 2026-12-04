/* Shim (not crypto): one-shot wrapper over qarma64_enc / qarma64_dec (QARMA-64, sigma2 S-box = the upstream default `sbox_use = 2`).
 * Key = w0 || k0 (16 bytes, big endian words), tweak 8 bytes, block 8 bytes, all big endian (the upstream test prints them as hex words).
 * The upstream main() is renamed away by -Dmain=nextssl_qarma_main in build.rs. pre.h (ours) renames the upstream typedef key_t, which clashes with POSIX key_t. */
#include <stdint.h>
#include <string.h>
unsigned long long qarma64_enc(unsigned long long plaintext, unsigned long long tweak, unsigned long long w0, unsigned long long k0, int rounds);
unsigned long long qarma64_dec(unsigned long long plaintext, unsigned long long tweak, unsigned long long w0, unsigned long long k0, int rounds);
static unsigned long long rd64(const unsigned char *p) {
    unsigned long long v = 0;
    int i;
    for (i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static void wr64(unsigned long long v, unsigned char *p) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (56 - 8 * i));
}
int shim_crypt(int enc, const unsigned char *key, size_t keylen, const unsigned char *tweak, int rounds, const unsigned char *in, unsigned char *out) {
    unsigned long long w0, k0, t, x, r;
    if (keylen != 16 || rounds < 5 || rounds > 7) return -1;
    w0 = rd64(key);
    k0 = rd64(key + 8);
    t = rd64(tweak);
    x = rd64(in);
    r = enc ? qarma64_enc(x, t, w0, k0, rounds) : qarma64_dec(x, t, w0, k0, rounds);
    wr64(r, out);
    w0 = k0 = x = r = 0;
    return 0;
}
