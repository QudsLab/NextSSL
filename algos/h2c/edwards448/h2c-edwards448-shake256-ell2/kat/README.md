# KAT provenance: h2c-edwards448-shake256-ell2

Source: ed448-goldilocks-0.14.0-pre.15/src/edwards/extended.rs (tests hash_with_test_vectors and encode; RFC 9380 appendix J.4.1 / J.4.2)
Messages, DSTs and affine (x,y) copied from that file; the expected output is x,y converted to RFC 8032 compressed Edwards448 point (57 bytes: y little-endian, top bit of the last byte = parity of x) by a script (no value invented). Tier unverified.
