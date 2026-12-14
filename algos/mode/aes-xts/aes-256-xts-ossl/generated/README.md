# Generated assembly (do not edit)

Output of OpenSSL's perlasm scripts in `../upstream/crypto` (OpenSSL 3.5.6, commit
286ddeaac037533bbdce65b3c689e3f7ffebf0f6), produced on 2026-12-14 with perl 5.42.2 and
`CC=clang` 23.1.6 (aesni-xts-avx512.pl emits its AVX-512 code only when `$CC` is a new enough
clang or gcc; with no `$CC` it emits an empty stub):

    CC=clang perl upstream/crypto/aes/asm/aesni-x86_64.pl     <flavour> generated/aesni-x86_64-<flavour>.S
    CC=clang perl upstream/crypto/aes/asm/aesni-xts-avx512.pl <flavour> generated/aesni-xts-avx512-<flavour>.S
    CC=clang perl upstream/crypto/x86_64cpuid.pl              <flavour> generated/x86_64cpuid-<flavour>.S

Flavours: `elf` (Linux, BSD, other ELF x86_64), `macosx` (Apple x86_64), `mingw64` (Windows x86_64:
GNU syntax with the Windows x64 ABI and SEH unwind tables; assembled by clang-cl, so no NASM).
`python tools/ossl_asm_gen.py <crate dir>` regenerates them and fails when the result differs.
