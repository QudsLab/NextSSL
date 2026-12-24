# Origin

BlockstreamResearch/secp256k1-zkp (mirror ElementsProject/secp256k1-zkp), commit
a2c9ab39ce6125a707bba7a69aac66da275b344e, MIT (LICENSE is upstream COPYING).

Verbatim copies: include/*.h; src/*.h (test and bench headers left out), src/secp256k1.c, src/precomputed_ecmult.c,
src/precomputed_ecmult_gen.c; src/modules/{rangeproof,generator}/*.h (tests left out). No file is changed. Global
symbols are renamed at build time.

kat/kat.json: fixed vectors 1-3 of test_rangeproof_fixed_vectors in src/modules/rangeproof/tests_impl.h.
