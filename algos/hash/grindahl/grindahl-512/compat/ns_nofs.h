/* NextSSL compat (not upstream code), wasm32-unknown-unknown only: that target has no file streams (libc++ leaves std::ifstream
 * incomplete), so the file-reading methods of the upstream's Hash.h get a stream type that never opens anything. The hash
 * itself does not use streams; TransformFile reports "file does not exist", as for a missing file. */
#pragma once
#include <fstream>
#include <ios>
namespace ns_nofs {
struct ifstream {
    ifstream() {}
    void open(const char *, std::ios_base::openmode = std::ios_base::in) {}
    bool is_open() const { return false; }
    void close() {}
    std::streampos tellg() { return std::streampos(std::streamoff(-1)); }
    ifstream &seekg(std::streampos, std::ios_base::seekdir = std::ios_base::beg) { return *this; }
    ifstream &seekg(std::streamoff, std::ios_base::seekdir) { return *this; }
    ifstream &read(char *, std::streamsize) { return *this; }
    std::streamsize gcount() const { return 0; }
    explicit operator bool() const { return false; }
    bool operator!() const { return true; }
};
}
#define ifstream ns_nofs::ifstream
