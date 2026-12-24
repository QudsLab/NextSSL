# KAT: chacha20-poly1305-openssh

`kat.json`: key_hex = K_2 || K_1 (64 bytes), nonce_hex = sequence number (4 bytes big-endian), aad_hex empty,
pt_hex = packet (4-byte length || payload), ct_hex = encrypted packet || tag. 5 vectors computed
independently with Python `cryptography` (ChaCha20 with a 64-bit counter and 64-bit nonce, Poly1305) from
OpenSSH's PROTOCOL.chacha20poly1305.
