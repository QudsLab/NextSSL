/* NextSSL compat header (NOT upstream code): NO ERROR QUEUE. Every function of the minimal layer reports failure
 * through its return value (0 / NULL / negative as in OpenSSL); the queue only ever carried a human-readable
 * reason. So ERR_get_error() is always 0 and ERR_print_errors_fp() prints nothing; callers must check returns. */
#ifndef OPENSSL_ERR_H
#define OPENSSL_ERR_H
#pragma once
#include <stdio.h>
#include <openssl/crypto.h>

static inline void ERR_print_errors_fp(FILE *fp) { (void)fp; }
static inline unsigned long ERR_get_error(void) { return 0; }
static inline unsigned long ERR_peek_error(void) { return 0; }
static inline unsigned long ERR_peek_last_error(void) { return 0; }
static inline void ERR_clear_error(void) {}
static inline void ERR_load_crypto_strings(void) {}
static inline void ERR_free_strings(void) {}
static inline void ERR_remove_thread_state(void *tid) { (void)tid; }


/* the error queue does not exist: raising an error is a no-op (the caller sees the failure through the return value) */
#define ERR_LIB_EVP 6
#define ERR_raise(lib, reason) ((void)(lib), (void)(reason))
#define ERR_raise_data(lib, reason, ...) ((void)(lib), (void)(reason))
#define EVPerr(f, r) ((void)(f), (void)(r))
#define EVP_F_EVP_DIGESTFINALXOF 174 /* openssl-1.1.1 evperr.h numbers; only names, nothing is queued */
#define EVP_R_NOT_XOF_OR_INVALID_LENGTH 178
#define EVP_R_INVALID_NULL_ALGORITHM 252
#define EVP_R_FINAL_ERROR 188

#endif
