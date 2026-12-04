/* NextSSL adapter (not upstream code). The unmodified kernel file is compiled into this
 * translation unit so the static `alg` (setkey/init/update/final) stays reachable. */
#include "upstream/michael_mic.c"

#define NS_CHUNK (1u << 30)

static void ns_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

/* One-shot Michael MIC: key 8 bytes, tag 8 bytes, any data length. Returns 0 on success. */
int michael_tag(const unsigned char *key, const unsigned char *data, size_t len, unsigned char *out) {
    struct crypto_shash tfm;
    struct shash_desc desc;
    int rc = alg.setkey(&tfm, key, 8);
    if (rc != 0) return rc;
    desc.tfm = &tfm;
    rc = alg.init(&desc);
    while (rc == 0 && len > 0) {
        size_t n = len > NS_CHUNK ? NS_CHUNK : len;
        rc = alg.update(&desc, data, (unsigned int)n);
        data += n;
        len -= n;
    }
    if (rc == 0) rc = alg.final(&desc, out);
    ns_wipe(&tfm, sizeof tfm);
    ns_wipe(&desc, sizeof desc);
    return rc;
}
