# btih: upstream

- Upstream: https://github.com/rhash/RHash
- Commit: 3f34a07e513b6ef252210bcd5b8b2d0b1221cdcb
- License: 0BSD (LICENSE in this folder)
- Files: `torrent.c` -> `torrent.c`, `torrent.h` -> `torrent.h`, `sha1.c` -> `sha1.c`, `sha1.h` -> `sha1.h`, `hex.c` -> `hex.c`, `hex.h` -> `hex.h`, `util.c` -> `util.c`, `util.h` -> `util.h`, `byte_order.c` -> `byte_order.c`, `byte_order.h` -> `byte_order.h`, `algorithms.h` -> `algorithms.h`, `rhash.h` -> `rhash.h`, `ustd.h` -> `ustd.h`, `sha_ni.h` -> `sha_ni.h`. Not modified.
- Algorithm: BitTorrent v1 info hash of one nameless file (BEP 3), as computed by RHash. Spec: https://www.bittorrent.org/beps/bep_0003.html
- Byte order: the byte arrays are passed to the upstream functions as they are
