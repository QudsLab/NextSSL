# ORIGIN: tetra-taa1-ta12

- repository: https://github.com/midnightbluelabs/tetra_crypto
- commit: defed030f6155ac70ff5d8bea97b348cb92ee1f6
- license: Apache-2.0
- copied verbatim: taa1.c, taa1.h, hurdle.c, hurdle.h, common.c, common.h, LICENSE (taa1.c calls HURDLE_enc_cbc from hurdle.c; common.h is included by both)
- wired entry point: ta12_ta22() only; the other TAxx/TBxx functions are compiled but not exposed
- reverse engineered from TETRA radio firmware by Midnight Blue (TETRA:BURST, 2023)
