/* NextSSL compat (not upstream code), wasm32 only: WASI has no process clock. rng.cpp mixes clock() into an unused
 * time stamp path and hrtimer.cpp only measures time; both read 0 here. */
#include <ctime>
#define clock() ((std::clock_t)0)
