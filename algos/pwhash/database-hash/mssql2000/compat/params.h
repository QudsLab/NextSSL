/* NextSSL compat (not upstream): the John the Ripper params.h constants the format plugins and formats.h use. */
#ifndef NSL_JTR_PARAMS_H
#define NSL_JTR_PARAMS_H
#include "arch.h"
#define PASSWORD_HASH_SIZES 7
#define PASSWORD_HASH_SIZE_0 0x10
#define PASSWORD_HASH_SIZE_1 0x100
#define PASSWORD_HASH_SIZE_2 0x1000
#define PASSWORD_HASH_SIZE_3 0x10000
#define PASSWORD_HASH_SIZE_4 0x100000
#define PASSWORD_HASH_SIZE_5 0x1000000
#define PASSWORD_HASH_SIZE_6 0x8000000
#define PH_MASK_0 (PASSWORD_HASH_SIZE_0 - 1)
#define PH_MASK_1 (PASSWORD_HASH_SIZE_1 - 1)
#define PH_MASK_2 (PASSWORD_HASH_SIZE_2 - 1)
#define PH_MASK_3 (PASSWORD_HASH_SIZE_3 - 1)
#define PH_MASK_4 (PASSWORD_HASH_SIZE_4 - 1)
#define PH_MASK_5 (PASSWORD_HASH_SIZE_5 - 1)
#define PH_MASK_6 (PASSWORD_HASH_SIZE_6 - 1)
#define SALT_HASH_SIZE 0x400
#define MAX_PLAINTEXT_LENGTH 125
#define PLAINTEXT_BUFFER_SIZE 0x80
#endif
