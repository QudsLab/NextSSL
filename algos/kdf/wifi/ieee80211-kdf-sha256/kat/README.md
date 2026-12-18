# KAT: ieee80211-kdf-sha256

`kat.json` fields: key_hex = K, salt_hex = data/context, info_hex = label (ASCII), out_hex = expected output; id names the source.
- 4 vectors computed independently with Python `hmac`/`hashlib` from the formula in the standard: HMAC-SHA256(K, i (LE16) || label || context || Length in bits (LE16)); Length is 16 bits, so at most 8191 bytes.
