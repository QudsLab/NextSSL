# KAT: des-pcbc

Vector 0 is OpenSSL test/destest.c pcbc_ok (the 29-byte cbc_data, which DES_pcbc_encrypt zero-pads to 32 bytes);
the rest are computed with Python `cryptography` single-DES ECB and the PCBC chaining, which reproduces vector 0 first.
