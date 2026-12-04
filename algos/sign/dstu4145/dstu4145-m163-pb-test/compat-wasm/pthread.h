/* NextSSL compat (not upstream): wasm32-unknown-unknown has no <pthread.h>. Single-threaded stubs, used only on that
 * target (build.rs adds compat-wasm/ to the include path there). */
#ifndef NS_PTHREAD_STUB_H
#define NS_PTHREAD_STUB_H
typedef unsigned long pthread_t;
typedef int pthread_mutex_t;
#define PTHREAD_MUTEX_INITIALIZER 0
static inline int pthread_mutex_lock(pthread_mutex_t *m) { (void)m; return 0; }
static inline int pthread_mutex_unlock(pthread_mutex_t *m) { (void)m; return 0; }
static inline pthread_t pthread_self(void) { return 1; }
#endif
