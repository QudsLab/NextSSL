# KAT provenance: kt256

- Source: RFC 9861 (KangarooTwelve and TurboSHAKE), section 5 "Test Vectors", all 18 KT256 vectors.
- URL: https://www.rfc-editor.org/rfc/rfc9861.txt
- sha256 of the file used: `ce6d2bc42c4f69e435fec1c3f237e100181c35c188fc672736c92d764e65899d` (downloaded 2026-11-28)
- `msg_ptn`/`custom_ptn` give the length of the RFC's ptn(n) pattern (bytes `i mod 251`) instead of listing megabytes of hex
  (the 17^5 and 17^6 messages are 1.4 MB and 24 MB). `out_tail`: the RFC prints only the last 64 bytes of a 10064-byte output.
- Independent of the upstream crate: these are the RFC's published values (the crate's tests cite the same RFC, but were not used).
- Generator for the json (scratch, outside the repo): D:\Dev\kat_work\dl3\kt256\gen_kt256.py.
