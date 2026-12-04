# Origin of macguffin

- URL: https://sources.debian.org/data/main/c/cfs/1.4.1-17/ (mcg.c, mcgsbox.c, mcg.h; Matt Blaze's Cryptographic File System 1.4.1, Debian copy)
  mcg.c   sha256 13ef59d588e1bc2e052e188bc7e971e44300291529978727b1005d03f5f11777
  mcgsbox.c sha256 e0cd1a4b8489e315526d097870b14ab8fb9c07808f27b3f6a772ef50c07a5e09
  mcg.h   sha256 38edd2943bd7e92893fa00d26479f9bb7251f86439fae96c04aee3c2c3e16c18
  retrieved: 2026-11-29
- license: NOASSERTION. Header: "Copyright (c) 1994 by AT&T ... Permission to use, copy, and modify this software without fee is hereby granted, provided that this entire notice is included in all copies" (see LICENSE). Custom text, no SPDX id. Owner must review.
- note: the three files are unmodified. The cipher is MacGuffin (Blaze and Schneier, 1994); this is the unrolled, constant-mask version by the co-designer (mcg.c) with table init and key setup (mcgsbox.c). Tier unverified: the package has no test vectors.
