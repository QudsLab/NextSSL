// NextSSL compat (not upstream code): the 64-bit byte swap (every target of the library is little-endian).
#include <cstdint>
#define SWAP64(x) __builtin_bswap64(x)
