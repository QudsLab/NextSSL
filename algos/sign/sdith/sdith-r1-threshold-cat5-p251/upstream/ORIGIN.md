# ORIGIN: sdith-r1-threshold-cat5-p251

- package: SDitH round-1 submission (NIST additional signatures), Reference_Implementation/Threshold_Variant/sdith_threshold_cat5_p251 (whole directory except Makefile, benchmark/, generator/ and non-portable Keccak backends)
- sources compiled: the Makefile's lists for this set (rnd.c hash.c xof.c gf251.c gf251-matrix.c gf251to4.c poly.c mpc.c witness.c precomputed.c keygen.c sign.c views.c commit.c share.c sign-mpcith-threshold-nfpr.c merkle-tree.c); Keccak: sha3/{KeccakHash,KeccakSponge,KeccakSpongetimes4,KeccakHashtimes4}.c + opt64/{KeccakP-1600-opt64,KeccakP-1600-times4-on1}.c (the `PLATFORM=opt64` libhash of sha3/Makefile)
- flags of the Makefile for this set: -DPARAM_THRESHOLD_NFPR_REF -DPARAM_GF251 -DPARAM_L5 -DNDEBUG
- randombytes: declared by the package, defined by the caller of its KAT generator; here by shim.c (the caller's EntropySource)
- license: NOASSERTION (see the package's Supporting_Documentation/IP_Statements)
