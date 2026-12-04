/* NextSSL compat header (NOT upstream code): configuration loading does not exist in the minimal build. These
 * calls have no cryptographic effect in callers; they succeed trivially because there is nothing to configure. */
#ifndef OPENSSL_CONF_H
#define OPENSSL_CONF_H
#pragma once
#include <openssl/crypto.h>

static inline void OPENSSL_config(const char *config_name) { (void)config_name; }
static inline void CONF_modules_free(void) {}
static inline void CONF_modules_unload(int all) { (void)all; }

#endif
