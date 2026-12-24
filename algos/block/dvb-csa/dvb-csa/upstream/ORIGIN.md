# dvb-csa: verbatim upstream

- Upstream: https://download.videolan.org/pub/videolan/libdvbcsa
- Sha256: 4db78af5cdb2641dfb1136fe3531960a477c9e3e3b6ba19a2754d046af3f456d
- License: GPL-2.0-or-later (LICENSE in this folder)
- Files: `src/dvbcsa_algo.c` -> `dvbcsa_algo.c`, `src/dvbcsa_block.c` -> `dvbcsa_block.c`, `src/dvbcsa_key.c` -> `dvbcsa_key.c`, `src/dvbcsa_stream.c` -> `dvbcsa_stream.c`, `src/dvbcsa_pv.h` -> `dvbcsa_pv.h`, `src/dvbcsa/dvbcsa.h` -> `dvbcsa/dvbcsa.h`. Not modified.
- Algorithm: DVB Common Scrambling Algorithm (CSA1), one 184-byte transport stream payload per call, 64-bit control word. Spec: https://www.videolan.org/developers/libdvbcsa.html
- Byte order: the byte arrays are passed to the upstream functions as they are
