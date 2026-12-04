// NextSSL compat (not upstream code): only genKey() draws random bytes and the adapter never calls it.
#include <cstdlib>
class CryptographicRandom {
public:
    static void fillBuffer(void *, int) { std::abort(); }
};
