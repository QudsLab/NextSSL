# lowmc: verbatim upstream

- Upstream: https://github.com/LowMC/lowmc
- Commit: e847fb160ad8ca1f373efd91a55b6d67f7deb425
- License: MIT (LICENSE in this folder)
- Files: `LowMC.cpp` -> `LowMC.cpp`, `LowMC.h` -> `LowMC.h`. Not modified.
- Algorithm: LowMC (EUROCRYPT 2015), 256-bit block, 80-bit key, 49 S-boxes, 12 rounds. Spec: https://eprint.iacr.org/2016/687
- Byte order: big-endian numbers (bit 0 = last bit of the array)
- The parameter set is the default of LowMC.h.
