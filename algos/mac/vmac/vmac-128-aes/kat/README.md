# KAT provenance: vmac-128-aes

- Crypto++ TestVectors/vmac.txt, block `VMAC(AES)-128` (https://github.com/weidai11/cryptopp@5873a73a231c95771f5bbf3466a484952fb22780); its header names draft-krovetz-vmac-01 as the source.
- `kat.json`: 9 vectors up to 4096 bytes (registry runner and glue.rs). `vmac-extra.json`: 2 vectors (long messages given as pattern * repeat || tail, and NotVerify tags), glue.rs only.
