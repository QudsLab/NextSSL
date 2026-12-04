# strumok-512

- URL: https://github.com/outspace/dstu8845
- Commit: 752b1e0c5f69f95e128738cf3c450ac8b49675a2 (HEAD at retrieval, 2026-11-29; into D:\Dev\kat_work\dl4\gh\outspace__dstu8845)
- License (SPDX): BSD-2-Clause (notice in the header of strumok.h; no LICENSE file in the repository, upstream/LICENSE is that notice extracted verbatim)
- Language: C
- Files, byte-identical to the repository (sha256):
  - strumok.c: 9b7c3b1d58ccf3a5cfb3a4bffbfe4c02ed2ac0d69f1fa7a348b88e0bfc67a5a2
  - strumok.h: b105171883a90e0cd0638cb79d89a28f1884e259f407dc008f07b9e587be98b6
- Source note: third-party implementation (Mykola Baibuz, 2019) of DSTU 8845:2019 (Strumok). Not the standard's own reference code.
- Wired: dstu8845_alloc / dstu8845_init (key_size 64) / dstu8845_crypt / dstu8845_free via shim.c (ours). main.c (benchmark with main()) is not used.
