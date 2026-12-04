# KAT provenance: belt-mac

`stb.json` was extracted by script (D:\Dev\kat_work\import\scripts\belt_gen.py) from the bee2 reference implementation's
own test file, which encodes the published standard vectors (STB 34.101.31-2020 annex A.17). Nothing was produced by
the crate under test (belt-mac 0.2.0).

- bee2: https://github.com/agievich/bee2 commit 4341f7a5c300f8e6dc292559e671eb899d831433
- test/crypto/belt_test.c sha256 `8b3ba3bc0f70058d2b829060cfc2ddb51f82fc105922b2821402a66e2e8a6ecc`
- src/crypto/belt/belt_block.c (H table the vectors index into) sha256 `472d1ea4410fe3d03876b69abf2dfb3faf4baa4f7ad1c23ae2b1db773daab397`
- crate source: https://static.crates.io/crates/belt-mac/belt-mac-0.2.0.crate sha256 `8b925daf494f7fee5501e18d4323bb0ee3951aac6596964e249551e3dac880a7`
