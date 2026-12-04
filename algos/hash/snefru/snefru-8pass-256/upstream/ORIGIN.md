# Origin of snefru-8pass-256

- URL: https://ftp.nluug.nl/security/coast/crypto/snefru/snefru.c (COAST archive, Snefru 2.5a, Ralph C. Merkle, Xerox, 29 Nov 1990)
  sha256: a8b6bce38055ac92c721c11690f54c49048568ba22ddd18841d632d2dd7897e8
  retrieved: 2026-11-29
- license: NOASSERTION. Header: "Copyright (c) Xerox Corporation 1989. All rights reserved." License to copy and use is granted provided the software is identified as the "Xerox Secure Hash Function"; derivative works must be identified as "derived from the Xerox Secure Hash Function"; notices must be retained (see LICENSE). Custom text, no SPDX id. Owner must review.
- note: snefru.c is stored unmodified. This crate builds it with -DSECURITY_LEVEL=8 -DOUTPUT_BLOCK_SIZE=8 (upstream compile-time parameters: 8 passes, 256-bit digest) and -Dmain=nextssl_unused_main. The same file is the source of all six snefru-<passes>pass-<bits> crates.
- Tier unverified (code from a third-party archive; the 2 and 4 pass variants have no published vectors in the file).
