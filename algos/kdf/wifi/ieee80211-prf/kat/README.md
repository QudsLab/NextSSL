# KAT: ieee80211-prf

`kat.json` fields: key_hex = K, salt_hex = data/context, info_hex = label (ASCII), out_hex = expected output; id names the source.
- 3 vectors from hostap `src/crypto/crypto_module_tests.c` (IEEE 802.11 PRF-SHA1 test cases), checked here against the formula too.
- 4 vectors computed independently with Python `hmac`/`hashlib` from the formula in the standard: HMAC-SHA1(K, label || 0x00 || data || i) for i = 0, 1, ... (one-byte counter: at most 255 blocks).
