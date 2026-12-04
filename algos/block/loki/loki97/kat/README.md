# KAT provenance: loki97

- Source: https://ftp.nic.funet.fi/pub/crypt/cryptography/symmetric/loki97/test.zip, sha256 e5e6403d213225d6e2debf02a5ccc5530a0b41dd64132b5ae6b0bf7d5fa3bd05 (designers' AES submission test files).
- ecb_single.txt (1 triple, 256-bit key), ecb_vk.txt (Variable Key KAT: 192 vectors per key size 128/192/256 = 576) and ecb_vt.txt (Variable Text KAT: 128 + 128 + 128 = 384) are replayed (961 vectors); values copied as written, lowercased.
- Not replayed: ecb_tbl.txt (10240 S-box table vectors), ecb_int.txt (intermediate values), the Monte Carlo files (ecb_e_m, ecb_d_m, cbc_e_m, cbc_d_m).
- The vectors come from the designers' Java implementation; the C reference is derived from it (two code bases), so they are independent of the code under test.
