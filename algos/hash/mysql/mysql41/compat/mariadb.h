/* NextSSL compat (not upstream, not crypto): stands in for a MariaDB header password.c includes. */
#ifndef NEXTSSL_MARIADB_COMPAT_H
#define NEXTSSL_MARIADB_COMPAT_H
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
typedef unsigned char uchar;
typedef unsigned char uint8;
typedef unsigned int uint;
typedef unsigned long ulong;
typedef char my_bool;
#ifndef __cplusplus
#include <stdbool.h>
#endif
#define DBUG_ASSERT(x) ((void)0)
#define MY_TEST(a) ((a) ? 1 : 0)
#define SCRAMBLE_LENGTH 20
#define SCRAMBLE_LENGTH_323 8
#define SCRAMBLED_PASSWORD_CHAR_LENGTH (SCRAMBLE_LENGTH * 2 + 1)
#define SCRAMBLED_PASSWORD_CHAR_LENGTH_323 (SCRAMBLE_LENGTH_323 * 2)
#define MY_SHA1_HASH_SIZE 20
#define PVERSION41_CHAR '*'
extern const char _dig_vec_upper[];
struct my_rnd_struct { unsigned long seed1, seed2, max_value; double max_value_dbl; };
void my_rnd_init(struct my_rnd_struct *rand_st, ulong seed1, ulong seed2);
double my_rnd(struct my_rnd_struct *rand_st);
void my_sha1(uchar *digest, const char *buf, size_t len);
void my_sha1_multi(uchar *digest, ...);
#endif
