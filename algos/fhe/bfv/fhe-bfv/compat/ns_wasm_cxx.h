/* NextSSL compat (not upstream), force-included only for C++ upstreams on wasm32.
 * 1. The wasi libc++ is built with _LIBCPP_HAS_NO_THREADS, so <mutex> declares no std::mutex, while
 *    upstreams such as Crypto++ guard lazy singletons with one. A wasm32 module without the threads
 *    proposal runs on one thread, so a lock that does nothing is exact.
 * 2. The wasi libc++abi has no exception support (__cxa_throw is missing). The glue validates every
 *    length and parameter before calling the upstream, so a throw is not expected; if one happens the
 *    module stops loudly (abort) instead of continuing. Weak, so the C++ libraries can link together. */
#if defined(__cplusplus) && !defined(NEXTSSL_WASI_CXX_H)
#define NEXTSSL_WASI_CXX_H
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <typeinfo>
#if defined(_LIBCPP_HAS_NO_THREADS)
namespace std {
class mutex {
public:
    constexpr mutex() noexcept = default;
    mutex(const mutex &) = delete;
    mutex &operator=(const mutex &) = delete;
    void lock() noexcept {}
    bool try_lock() noexcept { return true; }
    void unlock() noexcept {}
};
/* the lock types of <mutex> and <shared_mutex>, which the same libc++ leaves out: same interface, no locking */
class shared_mutex : public mutex {
public:
    void lock_shared() noexcept {}
    bool try_lock_shared() noexcept { return true; }
    void unlock_shared() noexcept {}
};
struct ns_lock_base {
    bool owned = false;
    bool owns_lock() const noexcept { return owned; }
    explicit operator bool() const noexcept { return owned; }
    void lock() noexcept { owned = true; }
    bool try_lock() noexcept { owned = true; return true; }
    void unlock() noexcept { owned = false; }
};
template <class M> class unique_lock : public ns_lock_base {
public:
    unique_lock() noexcept = default;
    explicit unique_lock(M &) noexcept { owned = true; }
    unique_lock(M &, defer_lock_t) noexcept {}
    unique_lock(M &, try_to_lock_t) noexcept { owned = true; }
    unique_lock(unique_lock &&o) noexcept { owned = o.owned; o.owned = false; }
    unique_lock &operator=(unique_lock &&o) noexcept { owned = o.owned; o.owned = false; return *this; }
};
template <class M> class shared_lock : public ns_lock_base {
public:
    shared_lock() noexcept = default;
    explicit shared_lock(M &) noexcept { owned = true; }
    shared_lock(M &, defer_lock_t) noexcept {}
    shared_lock(M &, try_to_lock_t) noexcept { owned = true; }
    shared_lock(shared_lock &&o) noexcept { owned = o.owned; o.owned = false; }
    shared_lock &operator=(shared_lock &&o) noexcept { owned = o.owned; o.owned = false; return *this; }
};
} // namespace std
#endif
extern "C" {
__attribute__((weak)) void *__cxa_allocate_exception(std::size_t n) noexcept {
    void *p = std::malloc(n);
    if (!p) std::abort();
    return p;
}
__attribute__((weak, noreturn)) void __cxa_throw(void *, std::type_info *, void (*)(void *)) {
    std::fputs("nextssl: C++ exception thrown in a wasm32 build (no exception support), aborting\
", stderr);
    std::abort();
}
}
#endif
