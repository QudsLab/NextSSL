# Origin of loki97

- URL: https://ftp.nic.funet.fi/pub/crypt/cryptography/symmetric/loki97/cref.zip
  file: cref.zip (Lawrie Brown's LOKI97 reference C for the AES competition, 1998)
  sha256: b3a46658a3b491188d2a55d57ce9e942b28b3c8722e29a6657f169a45a73ded6
  retrieved: 2026-11-28
- license: NOASSERTION. The file headers say "Copyright 1998 by Lawrie Brown & ITRACE (UNSW). All rights reserved." with no grant text; the cipher was an AES round-1 candidate. Owner must review.
- note: funet crypto archive, third-party hosted copy of the designers' code; stored unmodified. loki97.c and loki97.h were extracted unchanged into upstream/ (aestest.c, aestime.c, test_*.c and the Makefile are not used).
- The C code was derived from the designers' Java implementation (which produced the published test vectors, test.zip), so the KATs are independent of this code base.
