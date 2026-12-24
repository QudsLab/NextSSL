/* NextSSL: the upstream default 4 is a reduced test size; the paper gives r = 9 for the 128-bit key version. The untouched file is upstream/ref/qarmav2.h. */
#define QARMAV264_ROUNDS 9

/**
 * @brief Encrypts a 64 bit block using QARMAv2
 * 
 * @param plaintext pointer to a 64 bit plaintext
 * @param key pointer to a 128 bit key
 * @param tweak pointer to a 128 bit tweak
 * @param ciphertext pointer to a 64 bit array where the ciphertext will be written
 */
void QARMAV264_encrypt(uint64_t *plaintext, uint64_t *key, uint64_t *tweak, uint64_t *ciphertext);

/**
 * @brief Decrypts a 64 bit block using QARMAv2
 * 
 * @param ciphertext pointer to a 64 bit ciphertext
 * @param key pointer to a 128 bit key
 * @param tweak pointer to a 128 bit tweak
 * @param plaintext pointer to a 64 bit array where the plaintext will be written
 */
void QARMAV264_decrypt(uint64_t *ciphertext, uint64_t *key, uint64_t *tweak, uint64_t *plaintext);
