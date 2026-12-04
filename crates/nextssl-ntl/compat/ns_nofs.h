/* NextSSL compat (not upstream code), wasm32 only: libc++ there leaves std::ifstream/ofstream incomplete (no file streams). NTL
 * names them (fileio.cpp, verbose dumps in the factoring and LLL code), so stand-ins that never open a file take their place:
 * every open fails like an unwritable path (the stream is bad from the start), and NTL reports its usual file error. */
#pragma once
#include <fstream>
#include <istream>
#include <ostream>
namespace std {
namespace ns_nofs {
struct ofstream : public std::ostream {
    ofstream() : std::ostream(nullptr) {}
    void open(const char *, std::ios_base::openmode = std::ios_base::out) { setstate(std::ios_base::failbit); }
    bool is_open() const { return false; }
    void close() {}
};
struct ifstream : public std::istream {
    ifstream() : std::istream(nullptr) {}
    void open(const char *, std::ios_base::openmode = std::ios_base::in) { setstate(std::ios_base::failbit); }
    bool is_open() const { return false; }
    void close() {}
};
}
}
namespace ns_nofs = std::ns_nofs;
#define ifstream ns_nofs::ifstream
#define ofstream ns_nofs::ofstream
