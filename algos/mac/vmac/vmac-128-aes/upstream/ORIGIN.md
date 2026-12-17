# vmac-128-aes: Crypto++ VMAC (verbatim)

- Upstream: https://github.com/weidai11/cryptopp
- Commit: 5873a73a231c95771f5bbf3466a484952fb22780
- License: BSL-1.0 (LICENSE = Crypto++ License.txt, verbatim)
- Files: the Crypto++ core set of algos/aead/lea-gcm/lea-128-gcm without the LEA files, plus vmac.cpp/vmac.h. Not modified. Built portable (CRYPTOPP_DISABLE_ASM), namespace renamed `nextssl_vmac_128_aes_CryptoPP` by a -D define.
