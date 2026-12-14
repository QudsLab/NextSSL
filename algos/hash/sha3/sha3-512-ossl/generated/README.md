# Generated assembly (do not edit)

Output of OpenSSL's perlasm script in `../upstream/crypto` (OpenSSL 3.5.6, commit
286ddeaac037533bbdce65b3c689e3f7ffebf0f6), produced on 2026-12-15 with perl and `CC=clang` 23.1.6
(keccak1600-x86_64.pl has a single scalar path and no assembler probe):

    CC=clang perl upstream/crypto/sha/asm/keccak1600-x86_64.pl <flavour> generated/keccak1600-x86_64-<flavour>.S

Flavours: `elf` (Linux, BSD, other ELF x86_64), `macosx` (Apple x86_64), `mingw64` (Windows x86_64:
GNU syntax with the Windows x64 ABI and SEH unwind tables; assembled by clang-cl, so no NASM).
`python tools/ossl_asm_gen.py <crate dir>` regenerates them and fails when the result differs.
