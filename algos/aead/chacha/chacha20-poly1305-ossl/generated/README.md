# Generated assembly (do not edit)

Output of OpenSSL's perlasm scripts in `../upstream/crypto` (OpenSSL 3.5.6, commit
286ddeaac037533bbdce65b3c689e3f7ffebf0f6), produced on 2026-12-14 with perl 5.42.2 and
`CC="sh tools/perlasm_gas.sh"` (clang 23.1.6; the script answers the perlasm assembler probe like GNU as
2.42, as on OpenSSL's Linux build, so chacha-x86_64.pl and poly1305-x86_64.pl emit their AVX-512 code; with a
plain `CC=clang` they stop at AVX2). The `GAS` file here tells tools/ossl_asm_gen.py to do the same:

    CC="sh tools/perlasm_gas.sh" perl upstream/crypto/chacha/asm/chacha-x86_64.pl     <flavour> generated/chacha-x86_64-<flavour>.S
    CC="sh tools/perlasm_gas.sh" perl upstream/crypto/poly1305/asm/poly1305-x86_64.pl <flavour> generated/poly1305-x86_64-<flavour>.S
    CC="sh tools/perlasm_gas.sh" perl upstream/crypto/x86_64cpuid.pl              <flavour> generated/x86_64cpuid-<flavour>.S

Flavours: `elf` (Linux, BSD, other ELF x86_64), `macosx` (Apple x86_64), `mingw64` (Windows x86_64:
GNU syntax with the Windows x64 ABI and SEH unwind tables; assembled by clang-cl, so no NASM).
`python tools/ossl_asm_gen.py <crate dir>` regenerates them and fails when the result differs.
