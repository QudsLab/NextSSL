# KAT provenance: ecdh-brainpoolp512t1

Project Wycheproof and RFC 5639 publish no ECDH vectors for brainpoolP512t1, so the vectors come from an independent implementation: `openssl-ecdh_brainpoolP512t1.json`, 25 cases made by OpenSSL 3.5.6 (`openssl genpkey` for both parties, `openssl pkeyutl -derive` for the shared secret; tools: D:/Dev/kat_work/import/ecdh_openssl_vectors.py). The test checks pk_from_sk against OpenSSL's public key and the shared x-coordinate against OpenSSL's, for every case.
