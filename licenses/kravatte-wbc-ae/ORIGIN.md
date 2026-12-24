# ORIGIN: kravatte-wbc-ae

- repository: https://github.com/XKCP/XKCP
- commit: d789b57c26dd7d5f628f7527c2bd006bc33b6a93
- license: CC0-1.0 (every file carries the CC0 waiver; LICENSE as in the xoofff crate)
- files: lib/common/SnP-common.h, lib/common/align.h, lib/common/brg_endian.h, lib/common/load-store.h, lib/common/xkcp-memcmp.h, lib/low/KeccakP-1600/ref-64bits/KeccakP-1600-SnP.h, lib/low/KeccakP-1600/ref-64bits/KeccakP-1600-reference.c, lib/low/KeccakP-1600/ref-64bits/KeccakP-1600-reference.h, lib/high/Keccak/KeccakSponge.c, lib/high/Keccak/KeccakSponge.h, lib/high/Keccak/KeccakSponge.inc, tests/UnitTests/UT.c, tests/UnitTests/UT.h, lib/high/Kravatte/Kravatte.c, lib/high/Kravatte/Kravatte.h, lib/high/Kravatte/KravatteModes.c, lib/high/Kravatte/KravatteModes.h, tests/UnitTests/testKravatteModes.c; byte-identical.
- tests/UnitTests/testKravatteModes.c, UT.c and the Keccak sponge are built only on native targets, through compat/selftest.c,
  to replay XKCP's own checksum test; they are not part of the algorithm API.
