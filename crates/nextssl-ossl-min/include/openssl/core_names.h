/* NextSSL compat header (NOT upstream code): nearly empty. hmac.c includes it for provider parameter names;
 * the minimal build has no provider framework, so nothing is declared. */
#ifndef OPENSSL_CORE_NAMES_H
#define OPENSSL_CORE_NAMES_H
#pragma once
#define OSSL_DIGEST_PARAM_XOFLEN "xoflen" /* openssl core_names.h */
#endif
