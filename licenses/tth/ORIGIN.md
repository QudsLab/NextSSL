# tth: RHash librhash (verbatim)

- Upstream: https://github.com/rhash/RHash
- Commit: 3f34a07e513b6ef252210bcd5b8b2d0b1221cdcb
- License: 0BSD (COPYING)
- Files: `librhash/` sources tth.c, tiger.c, tiger_sbox.c, byte_order.c and every librhash header (only the headers these include are used). Not modified.
- Built with NO_IMPORT_EXPORT (librhash's context import/export is not used) and without USE_OPENSSL (librhash's own SHA-1/MD4/Tiger). Every global is renamed `nextssl__tth__*` by build.rs.
