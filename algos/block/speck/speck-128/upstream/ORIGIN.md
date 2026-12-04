# speck-128

- URL: https://github.com/weidai11/cryptopp
- Commit: 5873a73a231c95771f5bbf3466a484952fb22780
- License (SPDX): BSL-1.0 (Crypto++ License.txt, copied verbatim as LICENSE)
- Language: C++ (C++17, built with cc in C++ mode)
- Files: 52 (speck.cpp/speck.h plus the Crypto++ core needed to link; the core is the same closure as the simon-64 import, copied byte for byte from the pinned clone)
- Source note: SPECK128/128, /192 and /256 (NSA, 2013), Crypto++ implementation. KAT source: TestVectors/speck.txt (sha256 7c36e85d3819f4ef8dae9ad59e54251a508771abd25bcc0b658d2e5232509d8a), the three SPECK-128 entries marked 'Simon and Simon paper, Appendix C'.
