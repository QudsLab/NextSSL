# KAT provenance: dh-ffdhe3072

- 6 vectors made with OpenSSL 3.5.6 7 Apr 2026 (Library: OpenSSL 3.5.6 7 Apr 2026): `openssl genpkey -algorithm DH -pkeyopt group:ffdhe3072`; Z from `openssl pkeyutl -derive -pkeyopt dh_pad:1` (padded to the prime length, as Botan's raw agreement returns it). sk = party A's private exponent, peer_pk = party B's public value, ss = Z; 384 bytes each, big-endian.
- No published vector set for this group was found; OpenSSL is independent of Botan (differential vs OpenSSL).
