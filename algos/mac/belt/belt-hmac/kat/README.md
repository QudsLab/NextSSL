# KAT provenance: belt-hmac

`stb.json` was extracted by script (D:\Dev\kat_work\import\scripts\belt_gen.py) from the bee2 reference implementation's
own test file, which encodes the published standard vectors (STB 34.101.47-2017 annex B.1). Nothing was produced by
the crates under test (hmac 0.13.0 + belt-hash 0.2.1).

- bee2: https://github.com/agievich/bee2 commit 4341f7a5c300f8e6dc292559e671eb899d831433
- test/crypto/belt_test.c sha256 `8b3ba3bc0f70058d2b829060cfc2ddb51f82fc105922b2821402a66e2e8a6ecc`
- src/crypto/belt/belt_block.c (H table the vectors index into) sha256 `472d1ea4410fe3d03876b69abf2dfb3faf4baa4f7ad1c23ae2b1db773daab397`
