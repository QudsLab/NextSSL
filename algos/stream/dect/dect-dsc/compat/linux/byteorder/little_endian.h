/* NextSSL compat (not upstream code): every target of the library is little-endian. */
#define __cpu_to_le64(x) ((uint64_t)(x))
