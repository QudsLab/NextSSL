# ORIGIN: lac128

- NIST PQC round-2 package LAC-Round2.zip, sha256 e5cf8e60893195ce27de236244f1534f7ac5df5b240cd8296be2d387fe1bfcf3
- files: LAC/Reference_Implementation/{api.h, bch.c, bch.h, bch128.h, bch192.h, bch256.h, bin-lwe.c, bin-lwe.h, ecc.c, ecc.h, encrypt.c, kem.c, lac_param.h, rand.c, rand.h, rng.h}, byte-identical
- not compiled: rng.c (NIST AES-CTR DRBG; randombytes is the NextSSL shim), main/test files, ake/ke
- license: none in the package (NOASSERTION)
