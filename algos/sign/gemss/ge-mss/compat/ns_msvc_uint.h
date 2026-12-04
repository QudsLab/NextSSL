/* NextSSL compat (not upstream code), MSVC only: arch.h declares its own 64-bit UINT; windows.h has a 32-bit one. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define UINT ns_gemss_UINT
