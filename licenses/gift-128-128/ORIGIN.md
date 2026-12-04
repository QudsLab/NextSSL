# Origin of gift-128-128

- upstream: https://github.com/giftcipher/gift@f43c6b3e214e39c22dc0ae5efcc39297809d9b68
- file: implementations/reference/GIFT128-128_cipher.cpp (designers' reference C++, Siang Meng Sim), LICENSE
- license: MIT (Copyright (c) 2019 giftcipher)
- stored unmodified. Its main() and its iostream printing stay in the file; the build renames main like every other global, and shim.cpp (ours) silences cout around each call.
- sha256 GIFT128-128_cipher.cpp 8a0a2e6385ea02567ecd82fd0c33bb67de3a05ea2bd4d2319d0f0cb76c004c84
- sha256 LICENSE 69cabf83699a24bb91e8731ab4bc68c6d71bb6bc266af3a06966a9d437ae38ac
