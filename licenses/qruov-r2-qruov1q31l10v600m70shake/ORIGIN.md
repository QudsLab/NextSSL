# ORIGIN: qruov-r2-qruov1q31l10v600m70shake

- package: QR-UOV round 2 package (NIST additional signatures), Reference_Implementation/ref (all .c/.h files copied byte-identical)
- parameter set: qruov1q31L10v600m70 (-DQRUOV_* values from qruov_config.src; PRG: shake)
- rng.c (NIST AES-CTR-DRBG helper, OpenSSL) is copied but not compiled: randombytes comes from shim.c (the caller's EntropySource)
- qruov_config.h and api.h are generated at build time by the package's Makefile (it compiles and runs qruov_config_h_gen.c / api_h_gen.c); compat/ holds the same content, see the comments there
- license: NOASSERTION (package License file copied as ref/License)
