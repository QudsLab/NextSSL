#include <stdint.h>
#define ROUND 16
typedef uint32_t uint;
typedef unsigned char uchar;
typedef struct { uint fk[ROUND][2]; uint sk[ROUND][2]; uint ik[(ROUND/2)+1][2]; } unicorn_ek;
void UnicornScheduler(unicorn_ek *EK, const uint *mkey);
void UnicornEncode(const unicorn_ek *EK, const uint *p, uint *c);
void UnicornDecode(const unicorn_ek *EK, const uint *c, uint *p);
