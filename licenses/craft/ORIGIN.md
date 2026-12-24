# craft: verbatim upstream

- Upstream: https://github.com/hadipourh/craftanalysis
- Commit: 58d800df5b09ec9b990c5b82438cd1f91d7e974f
- License: GPL-3.0-or-later: no license text in the upstream; recorded, not granted
- Files: `ExperimentalVerification-Diff/craft4r.cpp` -> `craft4r.cpp`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: CRAFT (ToSC 2019/1), 64-bit block, 128-bit key, 64-bit tweak, 32 rounds. Spec: https://doi.org/10.13154/tosc.v2019.i1.5-45
- Byte order: nibbles in hexadecimal order, K0 || K1
- hadipourh's file is a modified version of the designers' implementation (GPL-3.0-or-later, header in the file).
