// NextSSL compat (not upstream code): the packet statistics timer is not used by one-block calls.
#ifndef NS_TIMER
#define NS_TIMER
class Timer {
public:
    void restart() {}
};
#endif
