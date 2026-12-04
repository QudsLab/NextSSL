# KAT provenance: h2c-edwards25519-sha512-ell2

Source: curve25519-dalek-5.0.0/src/edwards.rs (RFC_HASH_TO_CURVE_KAT, RFC_ENCODE_TO_CURVE_KAT; RFC 9380 appendix J.5.1 / J.5.2)
Messages, DSTs and affine (x,y) copied from that file; the expected output is x,y converted to RFC 8032 compressed Edwards point (32 bytes: y little-endian, top bit = parity of x) by a script (no value invented). Tier unverified.
