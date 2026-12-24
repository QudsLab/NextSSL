# KAT: ms-chapv2

`kat.json` fields: key_hex = password (UTF-8), salt_hex = challenge(s), info_hex = user name, out_hex = 24-byte response.
Published vectors are named in their id; the others are computed with pycryptodome MD4 and `cryptography` DES from
the RFC formulas (independent of the C code).
