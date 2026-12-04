# KAT provenance: hsalsa20

`vectors.json` was extracted by script (D:\Dev\kat_work\import\scripts\hcore_gen.py), nothing typed by hand and
nothing produced by the crate under test.

- libsodium test/default core1.c, core1.exp, core2.c, core2.exp at commit 8524e1f3129409416e66cb27c921d44fb70b4c87 (https://github.com/jedisct1/libsodium)
  - core1.c sha256 `c3661c594227c90e870d6344ca10f0dfd65b2e8f93868b886b956d70e89bf177`
  - core1.exp sha256 `58228faa0e7ec755ab98c972e57063f9b0f7f7cfc58c5cc6aed8acc9e0a75aeb`
  - core2.c sha256 `981e91e297000bdb44afbf31357b93eb43985cf770854514a1bbe8d85bd1dcf1`
  - core2.exp sha256 `e9a6c04ec05215e342f77d241c0b57dd4eb3527f5d688d7daee1473b9b69122b`
- downloaded 2026-11-28; the second vector's key is the first vector's output (the NaCl chain).

