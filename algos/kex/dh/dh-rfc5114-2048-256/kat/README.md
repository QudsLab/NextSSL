# KAT provenance: dh-rfc5114-2048-256

- 2 vectors from RFC 5114 Appendix A (party A: xA with yB, party B: xB with yA, both give Z); values left-padded to the prime length.
- 6 vectors made with OpenSSL 3.5.6 7 Apr 2026 (Library: OpenSSL 3.5.6 7 Apr 2026): `openssl genpkey -algorithm DH -pkeyopt group:dh_2048_256`; Z padded to the prime length (dh_pad:1). sk = private exponent, peer_pk = the other party's public value, ss = Z; 256 bytes each, big-endian.
