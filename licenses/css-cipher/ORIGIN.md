# css-cipher: upstream

- Upstream: https://download.videolan.org/pub/libdvdcss/1.4.3/libdvdcss-1.4.3.tar.bz2
- Sha256: 233cc92f5dc01c5d3a96f5b3582be7d5cee5a35a52d3a08158745d3d86070079
- License: GPL-2.0-or-later (LICENSE in this folder)
- Files: `src/csstables.h` -> `csstables.h`, `src/css.c` -> `css.c`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: CSS (DVD Content Scramble System) sector cipher, 40-bit title key, 40-bit sector seed. Spec: https://www.videolan.org/developers/libdvdcss.html
- Byte order: the byte arrays are passed to the upstream functions as they are
- Only the sector cipher; dvdcss_unscramble() works on bytes 0x80 to 0x7ff of a sector and takes the seed from bytes 0x54 to 0x58. The encryption direction is the inverse of the same steps. No published vector was found.
