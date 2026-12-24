# ORIGIN: bc-shamir

- repository: https://github.com/BlockchainCommons/bc-shamir
- commit: 5ef667f556a7df3214157448ceb4f9a51406e0ce
- license: BSD-2-Clause-Patent (LICENSE)
- files: src/{bc-shamir.h,hazmat.c,hazmat.h,interpolate.c,interpolate.h,shamir-constants.h,shamir.c,shamir.h} verbatim, no edits
- not copied: test/ (round trip only, no fixed expected shares), the build system
- dependency NOT in this repo: bc-crypto-base (https://github.com/BlockchainCommons/bc-crypto-base). The code uses two of its functions,
  `hmac_sha256(key, key_len, msg, msg_len, out32)` and `memzero(p, n)`. compat/bc-crypto-base/bc-crypto-base.h declares them,
  compat/bc_crypto_cb.c gives `hmac_sha256` to RustCrypto hmac 0.12.1 + sha2 0.10.9 (glue.rs `nextssl__bc_shamir__hmac_cb`) and `memzero`
  as a volatile wipe. No HMAC or SHA-256 is written here.
- scheme: SLIP-0039 raw Shamir (digest share at x=254, secret at x=255, 4-byte HMAC-SHA256 digest), secret 16..32 bytes and even,
  at most 16 shares; threshold 1 gives plain copies. The same scheme as the secret-sharing layer of Blockchain Commons SSKR (row sss-bip39-sss
  is the SSKR wrapper around this, not this crate).
