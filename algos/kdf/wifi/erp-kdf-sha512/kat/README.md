# KAT: erp-kdf-sha512

`kat.json` fields: key_hex = K, salt_hex = data/context, info_hex = label (ASCII), out_hex = expected output; id names the source.
- 4 vectors computed independently with Python `hmac`/`hashlib` from the formula in the standard: T(i) = HMAC-SHA512(K, T(i-1) || label || 0x00 || seed || i), i = 1..255.
