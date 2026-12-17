# KAT provenance: poly1305-aes

- `kat.json`: 108 `Verify` cases (`vectors`) and 108 `NotVerify` cases with one key byte changed (`not_verify`), from Crypto++ TestVectors/poly1305aes.txt, whose header names its source: https://cr.yp.to/mac/test.html and poly1305_gmpxx.cpp (the designer's test page).
  - URL: https://raw.githubusercontent.com/weidai11/cryptopp/5873a73a231c95771f5bbf3466a484952fb22780/TestVectors/poly1305aes.txt
- `msg_hex` = the 16-byte nonce followed by the message (the crate's data layout).
