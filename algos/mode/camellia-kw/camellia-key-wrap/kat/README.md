# KAT: camellia-key-wrap

RFC 3657 publishes no test vectors. All vectors are computed with Python `cryptography` Camellia-ECB (first checked
against the RFC 3713 Camellia-128 vector) and the RFC 3394 wrapping loop with the default IV A6A6A6A6A6A6A6A6.
