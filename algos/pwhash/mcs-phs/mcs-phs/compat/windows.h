/* NextSSL compat header (not upstream code): the few Windows types and status codes mcs_psw.cpp uses, with their
 * Windows values. Placed first on the include path so <windows.h> resolves here on every target. */
#ifndef NS_COMPAT_WINDOWS_H
#define NS_COMPAT_WINDOWS_H
#include <stddef.h>
#include <stdlib.h>
typedef unsigned long DWORD;
typedef unsigned char BYTE;
#define ERROR_SUCCESS 0L
#define ERROR_NOT_ENOUGH_MEMORY 8L
#define NTE_BAD_HASH ((int)0x80090002L)
#define NTE_BAD_LEN ((int)0x80090004L)
#define NTE_BAD_DATA ((int)0x80090005L)
#endif
