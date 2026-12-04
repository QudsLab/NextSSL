/* ours: qruov.c includes <unistd.h> and <strings.h> without using them; MSVC-style targets have neither. */
#if defined(_MSC_VER) && !defined(__clang__)
#else
#include_next <unistd.h>
#endif
