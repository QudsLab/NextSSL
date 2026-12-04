/* NextSSL compat header (NOT upstream code): intentionally empty. Upstream des/ecb_enc.c includes it without using
 * any BIO function; there is no BIO layer in the minimal build, so a caller that really uses BIO_* fails to compile. */
#ifndef OPENSSL_BIO_H
#define OPENSSL_BIO_H
#pragma once
#endif
