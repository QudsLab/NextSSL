/* NextSSL compat (not upstream code), force-included on wasm32 only: wasi libc++ has no filesystem, so it declares no file
 * streams, and Amastrid.cpp defines two file encryption methods that the library never calls. They compile against
 * in-memory streams here. */
#ifndef NS_WASM_FSTREAM
#define NS_WASM_FSTREAM
#ifdef __cplusplus
#include <fstream>
#include <sstream>
#if defined(_LIBCPP_HAS_NO_FILESYSTEM) || (defined(_LIBCPP_HAS_FILESYSTEM) && !_LIBCPP_HAS_FILESYSTEM)
namespace std {
template <>
class basic_ifstream<char, char_traits<char> > : public basic_stringstream<char> {
public:
    explicit basic_ifstream(const char *) { setstate(ios_base::failbit); }
    bool is_open() const { return false; }
    void close() {}
};
template <>
class basic_ofstream<char, char_traits<char> > : public basic_stringstream<char> {
public:
    explicit basic_ofstream(const char *) { setstate(ios_base::failbit); }
    bool is_open() const { return false; }
    void close() {}
};
} // namespace std
#endif
#endif
#endif
