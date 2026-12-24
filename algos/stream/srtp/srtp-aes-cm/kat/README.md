# KAT: srtp-aes-cm

key_hex = session key (16 or 32 bytes) || 14-byte salt, nonce_hex = SRTP IV before the salt, pt_hex/ct_hex any length.
Vectors 0-1 are libsrtp crypto/cipher/cipher_test_cases.c (AES-ICM-128 case 0 = the RFC 3711 B.2 keystream, AES-ICM-256
case 0); the rest are computed with Python `cryptography` AES-CTR (counter = (salt * 2^16) XOR IV), which reproduces
vectors 0-1 first.
