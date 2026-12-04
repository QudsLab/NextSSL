# ORIGIN: ctidh-1024

- https://codeberg.org/vula/highctidh commit 15e284352a9db95838744cbfe9fe7c570b262d17 (fork of the 2021 high-ctidh release at ctidh.isogeny.org)
- src/, byte-identical; portable backend (HIGHCTIDH_PORTABLE=1, fiat-crypto field arithmetic), no assembly.
- randombytes.c is not copied: shim.c supplies randombytes() from the caller's entropy source.
- Vectors: src/ctidh1024/vectors1024_test.go of the same commit.
