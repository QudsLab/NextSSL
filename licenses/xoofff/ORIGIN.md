# ORIGIN: xoofff

- repo = https://github.com/XKCP/XKCP, commit = d789b57c26dd7d5f628f7527c2bd006bc33b6a93
- files byte-identical: lib/common/SnP-common.h, lib/common/align.h, lib/common/brg_endian.h, lib/common/load-store.h, lib/high/Xoofff/Xoofff.c, lib/high/Xoofff/Xoofff.h, lib/low/Xoodoo/Xoodoo.h, lib/low/Xoodoo/ref/Xoodoo-SnP.h, lib/low/Xoodoo/ref/Xoodoo-reference.c, lib/low/KeccakP-1600/ref-64bits/KeccakP-1600-SnP.h, lib/low/KeccakP-1600/ref-64bits/KeccakP-1600-reference.c, lib/low/KeccakP-1600/ref-64bits/KeccakP-1600-reference.h, lib/high/Keccak/KeccakSponge.c, lib/high/Keccak/KeccakSponge.h, lib/high/Keccak/KeccakSponge.inc, tests/UnitTests/UT.c, tests/UnitTests/UT.h, tests/UnitTests/testXoofff.c
- tests/UnitTests/testXoofff.c, UT.c, the Keccak-p[1600] reference and the Keccak sponge are built only on native
  targets, through compat/selftest.c, to replay XKCP's own checksum test; they are not part of the algorithm API.
