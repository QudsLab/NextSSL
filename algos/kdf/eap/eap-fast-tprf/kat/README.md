# KAT: eap-fast-tprf

`kat.json` fields: key_hex = K, salt_hex = data/context, info_hex = label (ASCII), out_hex = expected output; id names the source.
- 4 vectors computed independently with Python `hmac`/`hashlib` from the formula in the standard: T1 = HMAC-SHA1(K, S || OutputLength (BE16) || 0x01), Ti = HMAC-SHA1(K, T(i-1) || S || OutputLength || i), S = label || 0x00 || seed; one-byte counter: at most 255 blocks.
