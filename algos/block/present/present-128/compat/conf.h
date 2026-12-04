/* ours, NOT upstream: replaces upstream conf/conf.h (the upstream asks every user to configure that file).
 * Same content as the upstream file except the key size: PRESENT-128 (128 bit key, 31 rounds). */
#ifndef CONF_H
#define CONF_H
#define CONF_PRESENT (1u)
#if CONF_PRESENT
#   define PRESENT_USE_KEY80  (0u)
#   define PRESENT_USE_KEY128 (1u)
#   define PRESENT_ROUND_COUNT (31u)
#endif
#endif  /* CONF_H */
