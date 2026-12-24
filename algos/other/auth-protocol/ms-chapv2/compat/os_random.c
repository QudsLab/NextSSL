/* NextSSL compat (ours, not crypto): ms_funcs.c references os_get_random() only in
 * encrypt_pw_block_with_password_hash() (MS-CHAPv2 password change), which NextSSL does not call. hostap's real one
 * lives in src/utils/os_unix.c with OS plumbing; this one refuses, so a call can never yield predictable bytes. */
#include <stddef.h>
int os_get_random(unsigned char *buf, size_t len) {
    (void)buf;
    (void)len;
    return -1;
}
