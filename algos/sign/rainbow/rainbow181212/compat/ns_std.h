/* NextSSL compat (not upstream code): the standard headers first, then `pow` (a constant of the upstream) gets its own name. */
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#define pow ns_pow
#define CRYPTO_NAMESPACE(x) nextssl__rainbow__##x
