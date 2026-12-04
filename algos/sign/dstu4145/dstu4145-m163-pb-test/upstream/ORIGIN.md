# ORIGIN: dstu4145-m163-pb-test

- package: UAPKI, library/uapkic (Specinfo Systems, Ukraine), DSTU 4145-2002 over the Annex B test curve M163_PB_TEST
- source URL: https://github.com/specinfo-ua/UAPKI
- commit: 1996c0fe56dbbc69f5b00d67784a5bc3033b57fe
- copied verbatim: library/uapkic include/ and the src/ files the build needs (dstu4145, ec, ec-cache, ec-internal, ec-default-params, math-ec2m-internal, math-ecp-internal, math-ec-point-internal, math-ec-precomp-internal, math-gf2m-internal, math-gfp-internal, math-int-internal, word-internal, byte-array, byte-array-internal, byte-utils-internal, stacktrace, pthread-impl) plus src/*.h
- NOT compiled: src/drbg.c, entropy.c, jitterentropy-*: shim.c supplies drbg_random() from the caller's entropy callback
- license: BSD-2-Clause (upstream/LICENSE = repository LICENSE; PrivatBank IT 2016 / UAPKI 2021 notices in the files)
- the other DSTU 4145 curves of ec-default-params.c (M163..M431, PB and ONB) ship no test vectors and are not wired
