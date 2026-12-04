/* NextSSL compat header (not upstream code): cl.exe has no GNU __attribute__; the annotations (aligned(16)) carry no semantics for the portable C. */
#ifndef NS_PRE_H
#define NS_PRE_H
#if defined(_MSC_VER) && !defined(__clang__)
#define __attribute__(x)
#endif
#endif
