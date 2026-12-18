# KAT provenance: dh-modp768

- 6 vectors made with OpenSSL 3.5.6 7 Apr 2026 (Library: OpenSSL 3.5.6 7 Apr 2026): `openssl genpkey -paramfile` with the RFC 2409 First Oakley Group (p from RFC 2409 section 6.1, g = 2); Z padded to the prime length (dh_pad:1). sk = private exponent, peer_pk = the other party's public value, ss = Z; 96 bytes each, big-endian.
