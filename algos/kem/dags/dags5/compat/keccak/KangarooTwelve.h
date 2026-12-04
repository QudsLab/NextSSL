/* NextSSL compat (not upstream code): the 2017 KangarooTwelve call of the package is XKCP's KT128 (same function). */
#include <stddef.h>
int KT128(const unsigned char *input, size_t inputByteLen, unsigned char *output, size_t outputByteLen, const unsigned char *customization, size_t customByteLen);
#define KangarooTwelve(i, il, o, ol, c, cl) KT128((i), (il), (o), (ol), (c), (cl))
