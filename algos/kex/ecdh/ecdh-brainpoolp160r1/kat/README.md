# KAT provenance: ecdh-brainpoolp160r1

- 12 vectors made with OpenSSL 3.5.6 7 Apr 2026 (Library: OpenSSL 3.5.6 7 Apr 2026) (`openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP160r1`, `openssl pkeyutl -derive -pkeyopt ecdh_cofactor_mode:1`, i.e. SP 800-56A cofactor ECDH as Crypto++ computes it; the same as plain ECDH when the cofactor is 1): sk = party A's scalar (20 bytes, big-endian), peer_pk = party B's uncompressed point, ss = the x-coordinate OpenSSL derives (20 bytes).
- No published vector set exists for this curve; OpenSSL is an implementation independent of Crypto++ (differential vs OpenSSL).
