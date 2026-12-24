# KAT: lrw-aes

`kat.json`: key_hex = AES key || tweak key, nonce_hex = index of the first block (16 bytes big-endian),
pt_hex / ct_hex = whole blocks. Vectors 0-3 are libtomcrypt's
lrw_test.c (IEEE P1619 draft vectors); the others are computed with Python `cryptography` AES-ECB and a GF(2^128)
multiply written from the LRW definition (C = E_K(P xor T) xor T, T = K2 * index), which also reproduces vectors 0-3.
