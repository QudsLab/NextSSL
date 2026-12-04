/* Shim (not crypto): one-shot wrapper over the upstream Snefru 2.5a routines (ConvertChunkOfBytes, Hash512, Increment64BitCounter).
 * The upstream main() reads stdin chunk by chunk; this is its loop over a memory buffer (same chunking, zero padding, bit counter,
 * final length block and big-endian word output). The upstream main() itself is renamed away by -Dmain in build.rs.
 * Parameters are compile-time macros of the upstream: SECURITY_LEVEL = 8 passes, OUTPUT_BLOCK_SIZE = 8 words (256 bit digest). */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#define NS_IN_WORDS 16
#define NS_CHUNK_WORDS (NS_IN_WORDS - OUTPUT_BLOCK_SIZE)
#define NS_CHUNK_BYTES (NS_CHUNK_WORDS * 4)
void ConvertChunkOfBytes();
void Hash512();
void Increment64BitCounter();
int shim_hash(const unsigned char *data, size_t len, unsigned char *out) {
    uint32_t hash[NS_IN_WORDS];
    uint32_t bitcount[2];
    char buf[NS_CHUNK_BYTES];
    size_t pos = 0, n;
    int i;
    memset(hash, 0, sizeof hash);
    bitcount[0] = 0;
    bitcount[1] = 0;
    do {
        n = len - pos;
        if (n > NS_CHUNK_BYTES) n = NS_CHUNK_BYTES;
        memset(buf, 0, sizeof buf);
        if (n > 0) memcpy(buf, data + pos, n);
        ConvertChunkOfBytes(buf, &hash[OUTPUT_BLOCK_SIZE]);
        Increment64BitCounter(bitcount, 8 * (int)n);
        if (n > 0) Hash512(hash, hash);
        pos += n;
    } while (n > 0);
    hash[NS_IN_WORDS - 2] = bitcount[0];
    hash[NS_IN_WORDS - 1] = bitcount[1];
    Hash512(hash, hash);
    for (i = 0; i < OUTPUT_BLOCK_SIZE; i++) {
        out[4 * i] = (unsigned char)(hash[i] >> 24);
        out[4 * i + 1] = (unsigned char)(hash[i] >> 16);
        out[4 * i + 2] = (unsigned char)(hash[i] >> 8);
        out[4 * i + 3] = (unsigned char)hash[i];
    }
    memset(hash, 0, sizeof hash);
    memset(buf, 0, sizeof buf);
    return 0;
}
