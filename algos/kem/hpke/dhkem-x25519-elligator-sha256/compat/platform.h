/* NextSSL compat (not GNUnet code): the declarations the GNUnet files need. The structs, enum values and the
 * KdfInputArgument macros repeat gnunet_crypto_lib.h / gnunet_common.h of the pinned commit. */
#ifndef NS_COMPAT_GNUNET
#define NS_COMPAT_GNUNET
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

enum GNUNET_GenericReturnValue { GNUNET_SYSERR = -1, GNUNET_NO = 0, GNUNET_OK = 1, GNUNET_YES = 1 };

#define GNUNET_assert(c) do { if (!(c)) abort(); } while (0)
#define GNUNET_break(c) do { (void)(c); } while (0)
#define GNUNET_log(...) do { } while (0)
#define GNUNET_log_from(...) do { } while (0)
#define GNUNET_memcpy(d, s, n) do { if (0 != (n)) memcpy((d), (s), (n)); } while (0)

/* network byte order without <arpa/inet.h> / winsock */
static inline uint16_t ns_htons(uint16_t v) {
    union { uint16_t u; uint8_t b[2]; } x;
    x.b[0] = (uint8_t)(v >> 8);
    x.b[1] = (uint8_t)v;
    return x.u;
}
#define htons(v) ns_htons(v)

struct GNUNET_ShortHashCode { uint32_t bits[256 / 8 / sizeof(uint32_t)]; };
struct GNUNET_CRYPTO_EcdhePublicKey { unsigned char q_y[256 / 8]; };
struct GNUNET_CRYPTO_EcdhePrivateKey { unsigned char d[256 / 8]; };
struct GNUNET_CRYPTO_ElligatorEcdhePrivateKey { unsigned char d[256 / 8]; };
struct GNUNET_CRYPTO_ElligatorRepresentative { uint8_t r[256 / 8]; };
struct GNUNET_CRYPTO_HpkePublicKey { uint32_t type; struct GNUNET_CRYPTO_EcdhePublicKey ecdhe_key; };
struct GNUNET_CRYPTO_HpkePrivateKey { uint32_t type; struct GNUNET_CRYPTO_EcdhePrivateKey ecdhe_key; };
struct GNUNET_CRYPTO_HpkeEncapsulation { unsigned char y[256 / 8]; };

struct GNUNET_CRYPTO_KdfInputArgument { const void *data; size_t data_length; };
#define GNUNET_CRYPTO_kdf_arg(d, s) ((struct GNUNET_CRYPTO_KdfInputArgument) { (const void *)d, s })
#define _HKDF_ARGS_VEC_HELPER(...) (struct GNUNET_CRYPTO_KdfInputArgument[]) { __VA_ARGS__ }
#define _HKDF_ARGS_VECLEN_HELPER(...) \
    sizeof(_HKDF_ARGS_VEC_HELPER(__VA_ARGS__)) / sizeof(struct GNUNET_CRYPTO_KdfInputArgument)
#define GNUNET_CRYPTO_hkdf_expand(result, out_len, prk, ...) \
    GNUNET_CRYPTO_hkdf_expand_v(result, out_len, prk, _HKDF_ARGS_VECLEN_HELPER(__VA_ARGS__), \
                                _HKDF_ARGS_VEC_HELPER(__VA_ARGS__))

enum GNUNET_GenericReturnValue GNUNET_CRYPTO_hkdf_expand_v(void *result, size_t out_len,
    const struct GNUNET_ShortHashCode *prk, size_t n, const struct GNUNET_CRYPTO_KdfInputArgument *args);
enum GNUNET_GenericReturnValue GNUNET_CRYPTO_hkdf_extract(struct GNUNET_ShortHashCode *prk, const void *xts,
    size_t xts_len, const void *skm, size_t skm_len);
void GNUNET_CRYPTO_random_block(void *buffer, size_t length);
bool GNUNET_CRYPTO_ecdhe_elligator_encoding(uint8_t random_tweak, struct GNUNET_CRYPTO_ElligatorRepresentative *r,
    const struct GNUNET_CRYPTO_EcdhePublicKey *pub);
void GNUNET_CRYPTO_ecdhe_elligator_decoding(struct GNUNET_CRYPTO_EcdhePublicKey *point, bool *high_y,
    const struct GNUNET_CRYPTO_ElligatorRepresentative *representative);
enum GNUNET_GenericReturnValue GNUNET_CRYPTO_ecdhe_elligator_key_get_public_norand(uint8_t random_tweak,
    const struct GNUNET_CRYPTO_ElligatorEcdhePrivateKey *sk, struct GNUNET_CRYPTO_EcdhePublicKey *pk,
    struct GNUNET_CRYPTO_ElligatorRepresentative *repr);
enum GNUNET_GenericReturnValue GNUNET_CRYPTO_ecdhe_elligator_key_get_public(
    const struct GNUNET_CRYPTO_ElligatorEcdhePrivateKey *sk, struct GNUNET_CRYPTO_EcdhePublicKey *pk,
    struct GNUNET_CRYPTO_ElligatorRepresentative *repr);
void GNUNET_CRYPTO_ecdhe_elligator_key_create(struct GNUNET_CRYPTO_ElligatorEcdhePrivateKey *sk);
void GNUNET_CRYPTO_ecdhe_elligator_initialize(void);
#endif
