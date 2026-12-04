# ORIGIN: sdith-r1-hypercube-cat3-gf256

- package: SDitH round-1 submission (NIST additional signatures), Reference_Implementation/Hypercube_Variant/sdith_hypercube_cat3_gf256 (whole directory except Makefile, benchmark/, generator/ and non-portable Keccak backends)
- sources compiled: the Makefile's lists for this set (gf2p32.c gf256.c hash-sha3.c rng.c treeprg.c sdith.c precomputed.c sign.c); Keccak: sha3/{KeccakHash,KeccakSponge,KeccakSpongetimes4,KeccakHashtimes4}.c + opt64/{KeccakP-1600-opt64,KeccakP-1600-times4-on1}.c (the `PLATFORM=opt64` libhash of sha3/Makefile)
- flags of the Makefile for this set: -DCAT_3 -DNDEBUG
- randombytes: declared by the package, defined by the caller of its KAT generator; here by shim.c (the caller's EntropySource)
- license: NOASSERTION (see the package's Supporting_Documentation/IP_Statements)
