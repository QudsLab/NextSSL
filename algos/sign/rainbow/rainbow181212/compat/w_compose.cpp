#include "ns_std.h"
#include "../upstream/Compose.cpp"
extern "C" int ns_keypair(unsigned char *pk, unsigned char *sk) { unsigned long a = 0, b = 0; return keypair(sk, &a, pk, &b); }
extern "C" int ns_sign(unsigned char *sm, const unsigned char *m, const unsigned char *sk) { unsigned long n = 0; return signedshortmessage(sm, &n, m, nv1, sk, 17838); }
extern "C" int ns_open(unsigned char *m, const unsigned char *sm, const unsigned char *pk) { unsigned long n = 0; return shortmessagesigned(m, &n, sm, ovn, pk, 22704); }
