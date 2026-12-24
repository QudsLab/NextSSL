# zipcrypto: upstream

- Upstream: https://github.com/madler/zlib
- Commit: 3a4e51569cbdf19726935cd308e69d395d051935
- License: Zlib (LICENSE in this folder)
- Files: `contrib/minizip/crypt.h` -> `crypt.h`. Not modified.
- Algorithm: ZipCrypto (traditional PKWARE encryption), password 1 to 256 bytes; the 12-byte header is part of the data. Spec: https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT
- Byte order: the byte arrays are passed to the upstream functions as they are
