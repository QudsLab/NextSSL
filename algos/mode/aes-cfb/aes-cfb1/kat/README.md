# KAT: aes-cfb1

key_hex (16/24/32 bytes), nonce_hex = IV, pt_hex/ct_hex in whole bytes (bits MSB first). The first three are NIST SP 800-38A F.3.1, F.3.3 and F.3.5 (16 bits each); the rest are computed with Python `cryptography` AES-ECB and SP 800-38A 6.3 with s = 1, which reproduces the NIST vectors first.
