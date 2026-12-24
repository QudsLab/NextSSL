typedef unsigned char BitSequence;
typedef unsigned long long DataLength; /* a typical 64-bit value */
typedef enum { SUCCESS = 0, FAIL = 1, BAD_HASHBITLEN = 2 } HashReturn;

typedef struct {
    BitSequence lfsr0[16];
    BitSequence lfsr1[16];
    BitSequence lfsr2[16];
    BitSequence lfsr3[16];
    BitSequence lfsr4[16];
    BitSequence lfsr5[16];
    BitSequence lfsr6[16];
    BitSequence lfsr7[16];
    BitSequence lfsr8[16];
    BitSequence lfsr9[16];
    BitSequence excessblock[32];
    int excessblocklength;
    long long totallength;
    int hashbitlen;
} hashState;

HashReturn Init(hashState *state, int hashbitlen);

HashReturn Update(hashState *state, const BitSequence *data,
                  DataLength databitlen);

HashReturn Final(hashState *state, BitSequence *hashval);

HashReturn Hash(int hashbitlen, const BitSequence *data,
                DataLength databitlen, BitSequence *hashval);

