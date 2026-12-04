// NextSSL compat (not upstream code): htonl for the 32-bit block code (little-endian targets).
#include <cstdint>
#define htonl(x) __builtin_bswap32(x)
