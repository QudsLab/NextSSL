# gmr-1: upstream

- Upstream: https://github.com/osmocom/osmo-gmr
- Commit: 2b983638688d0e3db0167672fcab0dd23062563b
- License: AGPL-3.0-or-later: no separate license file in the upstream
- Files: `src/l1/a5.c` -> `a5.c`, `include/osmocom/gmr1/l1/a5.h` -> `osmocom/gmr1/l1/a5.h`, `COPYING` -> `LICENSE`. Not modified.
- Algorithm: GMR-1 A5-GMR-1, 64-bit key, 19-bit frame number, downlink key stream. Spec: https://doi.org/10.1109/SP.2012.18
- Byte order: frame number: 24-bit big-endian, only the low 19 bits enter the cipher; key stream bits most significant first
- No published vector was found.
