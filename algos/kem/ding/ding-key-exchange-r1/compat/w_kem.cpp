/* NextSSL wrapper (not upstream code): the package builds kem.c with the C++ compiler. */
#include <iostream>
#include "kem.c" /* resolved through the include path, which points at the patched copy of upstream/src */
