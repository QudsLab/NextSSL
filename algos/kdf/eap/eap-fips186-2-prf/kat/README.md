# KAT: eap-fips186-2-prf

`kat.json` fields: key_hex = K, salt_hex = data/context, info_hex = label (ASCII), out_hex = expected output; id names the source.
- 4 vectors computed independently with Python `hmac`/`hashlib` from the formula in the standard: w_i = G(t, XKEY), XKEY = (1 + XKEY + w_i) mod 2^160, two w per 40-byte block; XKEY is the 20-byte key.
