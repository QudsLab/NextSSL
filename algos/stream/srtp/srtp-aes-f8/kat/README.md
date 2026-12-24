# KAT: srtp-aes-f8

key_hex = 16-byte AES key || salt (1..=16 bytes), nonce_hex = f8 IV, pt_hex/ct_hex any length. Vector 0 is RFC 3711 B.2 (also libtomcrypt f8_test_mode.c); the rest are computed with Python `cryptography` AES-ECB and RFC 3711 4.1.2.2, which reproduces the RFC vector first.
