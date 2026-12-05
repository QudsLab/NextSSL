/* NextSSL compat (not upstream code): the distributed config.h, as `configure` would write it for this build:
 *  - no GMP (NTL_GMP_LIP off; NTL's own long integer code, see Cargo.toml);
 *  - MSVC targets lack <pthread.h>, so the TLS hack is off there (thread_local is used instead);
 *  - wasm has no threads (std::mutex does not exist there): no threads, no TLS hack, no thread boost. */
#ifndef NS_NTL_CONFIG_WRAP
#define NS_NTL_CONFIG_WRAP
#include "../../upstream/include/NTL/config.h"
/* NTL's global-namespace names get the nextssl__ prefix (symbol rule; generated list) */
#include "nextssl_ntl_rename.h"
#undef NTL_GMP_LIP
#ifdef _MSC_VER
#undef NTL_TLS_HACK
#endif
#ifdef __wasm__
#undef NTL_THREADS
#undef NTL_THREAD_BOOST
#undef NTL_TLS_HACK
#endif
#endif
