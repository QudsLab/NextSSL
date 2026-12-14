#!/bin/sh
# CC for OpenSSL perlasm scripts (tools/ossl_asm_gen.py, crates with generated/GAS): answers the scripts'
# assembler probe (`$CC -Wa,-v ...`) the way GNU as 2.42 does, the binutils OpenSSL's Linux builds assemble with,
# so the scripts emit every code path that assembler supports (AVX-512 included; with a plain clang as CC they
# stop at AVX2). clang's integrated assembler, which builds the result, accepts all of it. Any other call runs
# clang (NEXTSSL_CLANG, else clang on PATH).
case " $* " in
*" -Wa,-v "*)
    echo "GNU assembler version 2.42 (x86_64-linux-gnu) using BFD version (GNU Binutils) 2.42" >&2
    exit 0
    ;;
esac
exec "${NEXTSSL_CLANG:-clang}" "$@"
