/* NextSSL compat (not upstream code): wolfCrypt's cl.exe optimisation barrier (wc_port.c is not compiled here).
 * An opaque call in its own translation unit keeps the zeroisation before it. */
#ifdef _MSC_VER
void wc_BarrierDataSink(void *ptr) {
    (void)ptr;
}
#else
typedef int ns_barrier_unused;
#endif
