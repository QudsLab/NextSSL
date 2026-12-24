# sc2000: verbatim upstream

- Upstream: https://embeddedsw.net/zip/Sc2000_Original.zip
- Sha256: 0621d0a9a8b8fcdc32055ea1de632958b5d0ea4bf7244a1e5dc626361247242c
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `sc2000.c` -> `sc2000.c`, `myasnikow_link.txt` -> `myasnikow_link.txt`. Modified (portability only): `sc2000.c`: `u32 ekey[64];` -> ``, `u32 *ek = &ekey[0];` -> ``, `setup (u32 * ukey)` -> `sc2000_setup (u32 * ukey, u32 * ek)`, ` crypt (u32 * in)` -> ` sc2000_crypt (u32 * in, const u32 * ek)`, ` decrypt (u32 * in)` -> ` sc2000_decrypt (u32 * in, const u32 * ek)`.
- Algorithm: SC2000 (FSE 2001), 128-bit block, 128-bit key, 6.5 rounds. Spec: https://www.cryptrec.go.jp/en/
- Byte order: big-endian 32-bit words
- The round keys were a global array; they are now a parameter, so the code is thread safe. The upstream file says 256-bit key, but its crypt() has the 56 round keys of the 128-bit version; with the 128-bit key it gives the published values.
