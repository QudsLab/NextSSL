/* vision: line-by-line C port of the Sage source in upstream/ (tier candidate), plus the NextSSL adapter (shim_*). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint64_t l, h; } fe;
#define M 4
#define NB 10
/* Vision(security_level = 128, nm = 512, m = 4) of instance_generator.sage: field GF(2)[x] / (x^128 + x^7 + x^2 + x + 1),
   primitive element x. BINV holds the inverse of the linear part of B as the images of x^0 .. x^127. */
static const fe B[4] = {
    {UINT64_C(0x47fc03fdb4a24e9b), UINT64_C(0x2396faafd5836f2c)},
    {UINT64_C(0x824f34050d28f353), UINT64_C(0x2b36bebc434e08ac)},
    {UINT64_C(0x7b2b5a0493b688f9), UINT64_C(0x8dd1efd3d0eaff4b)},
    {UINT64_C(0xb8992d8637b47d99), UINT64_C(0x3bc45642dc73d2a9)}
};
static const fe BINV[128] = {
    {UINT64_C(0xe6cace95eef2eaa5), UINT64_C(0xa89cd4a91227e7cf)},
    {UINT64_C(0x67c8fafed4b91c7d), UINT64_C(0xe8101612b092c982)},
    {UINT64_C(0x98eceac0b4d6186f), UINT64_C(0x29d08cc148f66b68)},
    {UINT64_C(0x1148668ff84e2345), UINT64_C(0xc14543f2afcdcbbd)},
    {UINT64_C(0xd185cfe9f0f12a4f), UINT64_C(0xabfe45a0046d9249)},
    {UINT64_C(0x21953a4e37983040), UINT64_C(0x8bc59888d93ab991)},
    {UINT64_C(0xa3341e20e8450530), UINT64_C(0x6ade5a5dafabfd9a)},
    {UINT64_C(0xfcbf2adf6b9c06eb), UINT64_C(0xab0304bb59c3702e)},
    {UINT64_C(0x49ac067468603f9a), UINT64_C(0xf6869997183d6bcc)},
    {UINT64_C(0xcfc1fa568aed61c1), UINT64_C(0xec663bea25809ffe)},
    {UINT64_C(0x0f231dceacd2725c), UINT64_C(0x50f761202814872c)},
    {UINT64_C(0xd203b4c7e6ef9a4c), UINT64_C(0x643416336c36f36e)},
    {UINT64_C(0x5382b8a6c069142b), UINT64_C(0x260080be79ba42e9)},
    {UINT64_C(0xaf863f37977f4266), UINT64_C(0x5632b8f8c62d23fe)},
    {UINT64_C(0xec5c2bbcd5fca3b9), UINT64_C(0xdf280868c2dc6441)},
    {UINT64_C(0x5a35abea78c46cde), UINT64_C(0xec03f993defe114a)},
    {UINT64_C(0xf1cb703b5931e571), UINT64_C(0xf064a34e422a0835)},
    {UINT64_C(0x5b75fec1a2271091), UINT64_C(0x5af6580a50188ee5)},
    {UINT64_C(0xb2c83e14e72ed9dc), UINT64_C(0x1f18e97d520ae339)},
    {UINT64_C(0x7c38cfe2d36b74f3), UINT64_C(0xa56daa745e2b4066)},
    {UINT64_C(0x6c2d3a30a4cea34e), UINT64_C(0x7f1612b60d2b2670)},
    {UINT64_C(0x42a53d211fea6b50), UINT64_C(0xe82ac67638e9da5e)},
    {UINT64_C(0x4ca2250af057aca4), UINT64_C(0xb9f0364676c8b9a6)},
    {UINT64_C(0xf8160d851c0b470e), UINT64_C(0xfedbe9f2aa601664)},
    {UINT64_C(0x15ea268af00a2143), UINT64_C(0x82a4fc293c5a771a)},
    {UINT64_C(0xf2b31c556328579e), UINT64_C(0x1cfaebae9760083c)},
    {UINT64_C(0x3542001b70f87c3b), UINT64_C(0xfdbacb8185573129)},
    {UINT64_C(0x3d3fee22e374372c), UINT64_C(0x4f8753edeaa5201d)},
    {UINT64_C(0x41d213e4539db409), UINT64_C(0x93f2b30518a62029)},
    {UINT64_C(0x741a689938ff724b), UINT64_C(0x0c76d2cac4f055c3)},
    {UINT64_C(0x0449634f2ab9c3d9), UINT64_C(0xfbd6de8d3e819c8b)},
    {UINT64_C(0xdaa44c47d2139dae), UINT64_C(0x910aa6e19fa4935a)},
    {UINT64_C(0x48aff522672777fc), UINT64_C(0xa583fa8f3fe57e3a)},
    {UINT64_C(0x080922d5af86d312), UINT64_C(0x2bcbab3688f9e8b6)},
    {UINT64_C(0x60dacd9d188a38f8), UINT64_C(0x396d5f6a33c58f98)},
    {UINT64_C(0x6c3cec84f0e09330), UINT64_C(0x4f512eda4eddb34a)},
    {UINT64_C(0x42d7e60ef13e57e0), UINT64_C(0xcece0bce279761cc)},
    {UINT64_C(0x7fdab02781dd756c), UINT64_C(0x804b5c2d951907bd)},
    {UINT64_C(0x5e001e32fb942511), UINT64_C(0xc916bbab25a1490a)},
    {UINT64_C(0x2445f804c8c48c82), UINT64_C(0xed6f8ed370b4537c)},
    {UINT64_C(0xfebae2b9a5801964), UINT64_C(0x3a752632e89963ec)},
    {UINT64_C(0x1ef7d7cd86c93e7a), UINT64_C(0x32d9678d2ac79bd5)},
    {UINT64_C(0x1ebf540ec0f9abf7), UINT64_C(0x871a5d4420bbba64)},
    {UINT64_C(0xd2ba4a9525cb220d), UINT64_C(0x784a3c061efc8de1)},
    {UINT64_C(0x5d5693220a63f351), UINT64_C(0x0b78f0a9f0f837ae)},
    {UINT64_C(0xf5b2c424a7461c63), UINT64_C(0xc4e140b844f1ce3c)},
    {UINT64_C(0xb8ae1fcaff73bcf1), UINT64_C(0x657e0be5e14d8d09)},
    {UINT64_C(0xfebb51a6136b9ca4), UINT64_C(0x031f1ca86e8f1e92)},
    {UINT64_C(0xd8928cb6be97acfc), UINT64_C(0x17d72283857627a4)},
    {UINT64_C(0xb9d1c4a26b60a7ce), UINT64_C(0xa3375130d0a4486c)},
    {UINT64_C(0x86927760277358ba), UINT64_C(0x01b99c9ab5d6cdc5)},
    {UINT64_C(0x3051a4d2c4ba9028), UINT64_C(0x262c25d6ea35fa2c)},
    {UINT64_C(0xcd82478a9db664bd), UINT64_C(0xc628fe8ccdef7e78)},
    {UINT64_C(0xddf55e1063467189), UINT64_C(0xc015dcb09e0890c0)},
    {UINT64_C(0x343c748eeeab6aef), UINT64_C(0xb15c16e625f0a3e2)},
    {UINT64_C(0xa92797a08b44bb45), UINT64_C(0xcb1400724d820fd9)},
    {UINT64_C(0x2f0a0cfdcf5a842f), UINT64_C(0x72b7d9b0d82a5574)},
    {UINT64_C(0x7811dc365256fb52), UINT64_C(0x712db6b9900c2e31)},
    {UINT64_C(0x243ab7d3b960a6a7), UINT64_C(0xb0659c803abdbc99)},
    {UINT64_C(0x93d37aa589902105), UINT64_C(0xc6ba4ecbdc370900)},
    {UINT64_C(0x5476a0db5b220581), UINT64_C(0x67f8f91cb07ed98c)},
    {UINT64_C(0x46713838e848e485), UINT64_C(0x3345b37fa700a340)},
    {UINT64_C(0x5c2a7df416422396), UINT64_C(0xd7e4015dbddcd676)},
    {UINT64_C(0xf5fc2665d481e4da), UINT64_C(0x71958b47092de730)},
    {UINT64_C(0xa6593433a8f6c631), UINT64_C(0xf9e569b79610426e)},
    {UINT64_C(0xffd5652d43dd36bd), UINT64_C(0xeb4fb91ccd0e9935)},
    {UINT64_C(0x5c3e156076b5295b), UINT64_C(0x159e164902ba360c)},
    {UINT64_C(0x152643c30b42fe5d), UINT64_C(0xf4dca85b17017fa2)},
    {UINT64_C(0x537abace77a808e1), UINT64_C(0x21ff5affcb383e77)},
    {UINT64_C(0x09e8af009be109cf), UINT64_C(0x1131a56fa25e100b)},
    {UINT64_C(0x502eec1b8a1d22c9), UINT64_C(0xad64032ebe966615)},
    {UINT64_C(0x787f56c574f55545), UINT64_C(0xdf23b15a40386350)},
    {UINT64_C(0x6af39c2068da5e62), UINT64_C(0x20dec2cac541306f)},
    {UINT64_C(0xa75eea3f76d5c097), UINT64_C(0xdf7d838df29cb3b6)},
    {UINT64_C(0x89973bd2834820ad), UINT64_C(0xb14381e8f58d4dfb)},
    {UINT64_C(0x4e24b18c141a3c97), UINT64_C(0xaa50f6f7902aba7c)},
    {UINT64_C(0xe8c8b828cf09c836), UINT64_C(0x0ca0aab65de81a34)},
    {UINT64_C(0xc5ae81e7770e6566), UINT64_C(0x48596cd2eb2b5a17)},
    {UINT64_C(0x203f3069905fc846), UINT64_C(0x224974da75522ebb)},
    {UINT64_C(0xfa35e04dd8762a28), UINT64_C(0xbf5ff65c4194b7e0)},
    {UINT64_C(0x70bb60545ea3149d), UINT64_C(0x1c1674f245391bff)},
    {UINT64_C(0x9ae14b1aa9c57337), UINT64_C(0x7d5e23c8c9f948cd)},
    {UINT64_C(0xad2f606f290c5b1d), UINT64_C(0x2ee7ba45daac1653)},
    {UINT64_C(0x6c551a45929a576b), UINT64_C(0xd943ea24952cb997)},
    {UINT64_C(0x8ac8e7becfec71ad), UINT64_C(0xa5689e01e6b07f8f)},
    {UINT64_C(0x41a13f7c3790f4dc), UINT64_C(0x3130e3480951a92b)},
    {UINT64_C(0x64c0155f300d1ec9), UINT64_C(0x3b61dbf4d2b3783c)},
    {UINT64_C(0xdcd86d05b7292644), UINT64_C(0x56e2bc38b25e2761)},
    {UINT64_C(0xd076231ee6ade362), UINT64_C(0xb5c67243e75457c4)},
    {UINT64_C(0x7d29b4ca97248d6d), UINT64_C(0x6dac5d549adae520)},
    {UINT64_C(0x34714f29db573e1e), UINT64_C(0x289b5780469445b9)},
    {UINT64_C(0x7dce6d82f26e419f), UINT64_C(0xccb7dbcca9f3238d)},
    {UINT64_C(0x2deb0be9b11678fc), UINT64_C(0xefc9297829440720)},
    {UINT64_C(0x454b3e5b9bc89a91), UINT64_C(0x0cd504a84ec78a10)},
    {UINT64_C(0x3c1f7d67ba7a1942), UINT64_C(0xcadf092c8aaa6c02)},
    {UINT64_C(0x87894cb715697117), UINT64_C(0xe64b3f4f6cf9dd6d)},
    {UINT64_C(0x0465d9f3af6bf8a4), UINT64_C(0x828fe34c6fc48047)},
    {UINT64_C(0x88d3763b1861cf26), UINT64_C(0x251a8486e2df73dc)},
    {UINT64_C(0x418519f716c3b7ae), UINT64_C(0xd7af6b3e422412c8)},
    {UINT64_C(0xbe289e741f22514d), UINT64_C(0x1521d1d47e09a43d)},
    {UINT64_C(0x6a36c234af7d1991), UINT64_C(0xe76c1eb73e2f09f0)},
    {UINT64_C(0x67b1696b60f28323), UINT64_C(0x396c40383175c7b4)},
    {UINT64_C(0xbf9ddd10e405f6ba), UINT64_C(0x123c2b4a59048d9f)},
    {UINT64_C(0x21db0b3061bd2b26), UINT64_C(0x94513f3be4c78665)},
    {UINT64_C(0x915ac0ca10b3381b), UINT64_C(0x745e5b70a017a37d)},
    {UINT64_C(0xa9967041e7413d10), UINT64_C(0xb9acf48788ce1935)},
    {UINT64_C(0x3429046cbc2a654e), UINT64_C(0x81d235e7c3e37f70)},
    {UINT64_C(0xc704da8089140f73), UINT64_C(0x882f3629cd8c6549)},
    {UINT64_C(0x14780cfe5c8ee6f7), UINT64_C(0x7be74ae4a5dc27e2)},
    {UINT64_C(0x29810be05ea96fc9), UINT64_C(0x4c2bfc2250e9e13e)},
    {UINT64_C(0xc91af9d75bb05d02), UINT64_C(0xbc8950cde205e365)},
    {UINT64_C(0x8539415bc60d1af4), UINT64_C(0x3d6e52a0ebc6d102)},
    {UINT64_C(0x327cf40412e509fd), UINT64_C(0xd23c9e132fd0ef97)},
    {UINT64_C(0xddf92bcb1eb9e6a7), UINT64_C(0x273368a6a4646cdb)},
    {UINT64_C(0x2c91098a9d07250e), UINT64_C(0x254a6eb8faf5416b)},
    {UINT64_C(0x7ff7d662e6ccd561), UINT64_C(0xc2c2cf5bf8251514)},
    {UINT64_C(0xe524dc61dfc5eb5a), UINT64_C(0xd789cc966e93d008)},
    {UINT64_C(0x2c1e8c921e55053f), UINT64_C(0xfb267bc26d2835d0)},
    {UINT64_C(0xcef3f4c328360d81), UINT64_C(0xb5b0a682e2a18482)},
    {UINT64_C(0x20241c240345e5f0), UINT64_C(0x4ea4529033ce0d20)},
    {UINT64_C(0x2a3b35ecbaa123ab), UINT64_C(0x9eba109beadc0e95)},
    {UINT64_C(0x5094e4d159168aa5), UINT64_C(0x2049c45affedd9f4)},
    {UINT64_C(0xce87bfa171785d31), UINT64_C(0xc648e61706d74bc6)},
    {UINT64_C(0x4525c17732af7903), UINT64_C(0x58a09c31467a8838)},
    {UINT64_C(0x0b143577e0fa58a2), UINT64_C(0x2c14389c78cdf7e6)},
    {UINT64_C(0xe91950db45d773c9), UINT64_C(0x7940933707322b20)},
    {UINT64_C(0xa1471ca0a31fb475), UINT64_C(0x4fa7e3d4b484fb85)},
    {UINT64_C(0x0a4d91f84d43683e), UINT64_C(0x5d66dea352bf82d3)}
};
static const fe MDS[16] = {
    {UINT64_C(0x0000000000000040), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x00000000000003c0), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x00000000000018c0), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x000000000000dec0), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x0000000000000078), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x00000000000002e8), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x0000000000001248), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x0000000000008508), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x0000000000000036), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x000000000000014a), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x00000000000009f2), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x0000000000004182), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x000000000000000f), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x0000000000000063), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x000000000000037b), UINT64_C(0x0000000000000000)},
    {UINT64_C(0x0000000000001a4b), UINT64_C(0x0000000000000000)}
};
static const fe MDSINV[16] = {
    {UINT64_C(0x0000000000000037), UINT64_C(0x6f50000000000000)},
    {UINT64_C(0x000000000000004b), UINT64_C(0x9280000000000000)},
    {UINT64_C(0x000000000000001b), UINT64_C(0x3400000000000000)},
    {UINT64_C(0x0000000000000011), UINT64_C(0x2000000000000000)},
    {UINT64_C(0x000000000000001e), UINT64_C(0x3c6c000000000000)},
    {UINT64_C(0x0000000000000073), UINT64_C(0xe260000000000000)},
    {UINT64_C(0x0000000000000069), UINT64_C(0xd700000000000000)},
    {UINT64_C(0x0000000000000014), UINT64_C(0x2800000000000000)},
    {UINT64_C(0x0000000000000041), UINT64_C(0x8576000000000000)},
    {UINT64_C(0x0000000000000033), UINT64_C(0x6430000000000000)},
    {UINT64_C(0x0000000000000026), UINT64_C(0x4f80000000000000)},
    {UINT64_C(0x0000000000000033), UINT64_C(0x6400000000000000)},
    {UINT64_C(0x0000000000000069), UINT64_C(0xd64a000000000000)},
    {UINT64_C(0x000000000000000a), UINT64_C(0x14d0000000000000)},
    {UINT64_C(0x0000000000000055), UINT64_C(0xac80000000000000)},
    {UINT64_C(0x0000000000000037), UINT64_C(0x6c00000000000000)}
};
static const fe INITIAL[4] = {
    {UINT64_C(0xf76d8db69e0e0c71), UINT64_C(0x8d081892ec71b5a9)},
    {UINT64_C(0x4e5cd21ee8dae14f), UINT64_C(0xecc5f07e74fd25ee)},
    {UINT64_C(0x9def67652d3b1f13), UINT64_C(0x0a97ee5a0c11c61c)},
    {UINT64_C(0x4d4facb2d2977d2d), UINT64_C(0x0094940188ad927e)}
};
static const fe CMATRIX[16] = {
    {UINT64_C(0xc7dfe278bb24bd99), UINT64_C(0x1934482c00033053)},
    {UINT64_C(0xb0a4fe88fd625e2b), UINT64_C(0x4d087a611d8d987a)},
    {UINT64_C(0x22910c408266852b), UINT64_C(0x64cbdc090dcc8432)},
    {UINT64_C(0xfaf283516e96a7b7), UINT64_C(0x498babd5b0e00c2d)},
    {UINT64_C(0x7a71259b3d7ca6f3), UINT64_C(0x0d79bdadca110e9d)},
    {UINT64_C(0x74939cfb1fecefeb), UINT64_C(0x9e3c9ed0753489ca)},
    {UINT64_C(0x3eba31d279fb0335), UINT64_C(0xa16dd0f259f6a502)},
    {UINT64_C(0xf15140bdb97e3a5f), UINT64_C(0x766f691dd6d757c9)},
    {UINT64_C(0xdf013196c35be81d), UINT64_C(0xe24ffba90e67d9c1)},
    {UINT64_C(0x2725287e004fe6a7), UINT64_C(0x0ba386cbb7f56921)},
    {UINT64_C(0x0c2fc08024f3acf3), UINT64_C(0x1602a2fd02d20363)},
    {UINT64_C(0x481bf1e20f0606e7), UINT64_C(0x5d293a969c88c7a2)},
    {UINT64_C(0x94c196a15c5edcff), UINT64_C(0x393efd081e2600b7)},
    {UINT64_C(0x863d783916c5c4c7), UINT64_C(0x8cc5a5d78b847d00)},
    {UINT64_C(0xe52ca6741fc17dbd), UINT64_C(0x20f1881c52850567)},
    {UINT64_C(0xea235c9ca0003873), UINT64_C(0x997103dc4a02b61d)}
};
static const fe CCONST[4] = {
    {UINT64_C(0x619caab65e621771), UINT64_C(0x98968022ed18f5aa)},
    {UINT64_C(0xb369d3a1c5cf14a5), UINT64_C(0xa9baacd5af71f43d)},
    {UINT64_C(0x6c9da9ad15d76f6d), UINT64_C(0x0adfd70165fcc93c)},
    {UINT64_C(0xfd9ed57fbe2f9793), UINT64_C(0x3a92edf0fedaf5c7)}
};
static fe add(fe a, fe b) { a.l ^= b.l; a.h ^= b.h; return a; }
static fe mul(fe a, fe b) {
    fe r = {0, 0}; int i;
    for (i = 0; i < 128; i++) {
        uint64_t m = 0 - (b.l & 1), c = 0 - (a.h >> 63);
        r.l ^= a.l & m; r.h ^= a.h & m;
        b.l = b.l >> 1 | b.h << 63; b.h >>= 1;
        a.h = a.h << 1 | a.l >> 63; a.l = a.l << 1 ^ (c & 0x87);
    }
    return r;
}
static fe inverse(fe a) { fe r = {1, 0}; int i; for (i = 0; i < 127; i++) { a = mul(a, a); r = mul(r, a); } return r; } /* a^(2^128 - 2) */
static fe affine(fe x) { fe r = B[0]; int j; for (j = 1; j < 4; j++) { r = add(r, mul(B[j], x)); x = mul(x, x); } return r; }
static fe affine_inverse(fe x) {
    fe r = {0, 0}; int j;
    x = add(x, B[0]);
    for (j = 0; j < 128; j++) { uint64_t m = 0 - ((j < 64 ? x.l >> j : x.h >> (j - 64)) & 1); r.l ^= BINV[j].l & m; r.h ^= BINV[j].h & m; }
    return r;
}
static void matmul(const fe *a, fe *s) {
    fe t[M]; int i, j;
    for (i = 0; i < M; i++) { t[i].l = t[i].h = 0; for (j = 0; j < M; j++) t[i] = add(t[i], mul(a[M * i + j], s[j])); }
    for (i = 0; i < M; i++) s[i] = t[i];
}
static void addto(fe *s, const fe *k) { int i; for (i = 0; i < M; i++) s[i] = add(s[i], k[i]); }
static void step(fe *s, int r) { int i; for (i = 0; i < M; i++) { s[i] = inverse(s[i]); s[i] = r % 2 == 0 ? affine_inverse(s[i]) : affine(s[i]); } matmul(MDS, s); }
static void unstep(fe *s, int r) { int i; matmul(MDSINV, s); for (i = 0; i < M; i++) s[i] = inverse(r % 2 == 0 ? affine(s[i]) : affine_inverse(s[i])); }
static void load(fe *s, const unsigned char *p) { int i, j; for (i = 0; i < M; i++) { s[i].l = s[i].h = 0; for (j = 7; j >= 0; j--) { s[i].l = s[i].l << 8 | p[16 * i + j]; s[i].h = s[i].h << 8 | p[16 * i + 8 + j]; } } }
static void store(unsigned char *p, const fe *s) { int i, j; for (i = 0; i < M; i++) for (j = 0; j < 8; j++) { p[16 * i + j] = (unsigned char)(s[i].l >> 8 * j); p[16 * i + 8 + j] = (unsigned char)(s[i].h >> 8 * j); } }
typedef struct { fe k[2 * NB + 1][M]; } shim_ctx;
static void setup(shim_ctx *c, const unsigned char *key) {
    fe inj[M], k[M]; int r, i;
    for (i = 0; i < M; i++) inj[i] = INITIAL[i];
    load(k, key); addto(k, inj);
    memcpy(c->k[0], k, sizeof k);
    for (r = 0; r < 2 * NB; r++) { matmul(CMATRIX, inj); addto(inj, CCONST); step(k, r); addto(k, inj); memcpy(c->k[r + 1], k, sizeof k); }
}
static void enc(const shim_ctx *c, const unsigned char *in, unsigned char *out) { fe s[M]; int r; load(s, in); addto(s, c->k[0]); for (r = 0; r < 2 * NB; r++) { step(s, r); addto(s, c->k[r + 1]); } store(out, s); }
static void dec(const shim_ctx *c, const unsigned char *in, unsigned char *out) { fe s[M]; int r; load(s, in); for (r = 2 * NB - 1; r >= 0; r--) { addto(s, c->k[r + 1]); unstep(s, r); } addto(s, c->k[0]); store(out, s); }

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

void *shim_new(const unsigned char *key, int keylen) {
    shim_ctx *c;
    if (keylen != 64) return NULL;
    c = (shim_ctx *)calloc(1, sizeof(shim_ctx));
    if (c == NULL) return NULL;
    setup(c, key);
    return c;
}

int shim_enc(const void *c, const unsigned char *in, unsigned char *out) {
    enc((const shim_ctx *)c, in, out);
    return 0;
}

int shim_dec(const void *c, const unsigned char *in, unsigned char *out) {
    dec((const shim_ctx *)c, in, out);
    return 0;
}

void shim_free(void *c) {
    if (c != NULL) {
        wipe(c, sizeof(shim_ctx));
        free(c);
    }
}
