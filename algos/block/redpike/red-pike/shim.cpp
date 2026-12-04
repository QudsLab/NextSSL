// NextSSL shim (not crypto): one-block calls of the upstream class. Block and key are two 32-bit words each, read
// little-endian from the caller's bytes.
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <openGPMP/nt/redpike.hpp>

struct ns_key {
    uint32_t k[2];
};

static uint32_t ld(const unsigned char *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void st(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static int ns_apply(const void *c, const unsigned char *in, unsigned char *out, bool enc) {
    const ns_key *s = static_cast<const ns_key *>(c);
    uint32_t x[2] = {ld(in), ld(in + 4)};
    gpmp::nt::RedPike rp;
    if (enc)
        rp.encrypt(x, s->k);
    else
        rp.decrypt(x, s->k);
    st(out, x[0]);
    st(out + 4, x[1]);
    return 0;
}

extern "C" void *nextssl__red_pike__shim_new(const unsigned char *key, int keylen) {
    if (keylen != 8) return NULL;
    ns_key *s = new (std::nothrow) ns_key;
    if (s == NULL) return NULL;
    s->k[0] = ld(key);
    s->k[1] = ld(key + 4);
    return s;
}

extern "C" int nextssl__red_pike__shim_enc(const void *c, const unsigned char *in, unsigned char *out) { return ns_apply(c, in, out, true); }

extern "C" int nextssl__red_pike__shim_dec(const void *c, const unsigned char *in, unsigned char *out) { return ns_apply(c, in, out, false); }

extern "C" void nextssl__red_pike__shim_free(void *c) {
    if (c != NULL) {
        volatile unsigned char *p = static_cast<unsigned char *>(c);
        for (size_t i = 0; i < sizeof(ns_key); i++) p[i] = 0;
        delete static_cast<ns_key *>(c);
    }
}
