# ORIGIN: qc-mdpc-mdpc

- package: NIST submission package QC_MDPC_KEM.zip
- source URL: https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/round-1/submissions/QC_MDPC_KEM.zip
- sha256: c8b6d10fdafd5bdf26c03cfa5594c192a63f45c0a3b33089908a78a7a5bbfd36
- parameter set directory: QC-MDPC KEM - Atsushi Yamada/Reference_Implementation/kem/mdpc
- copied verbatim (whole top-level subtree)
- license: NOASSERTION unless the package states one

## XKCP support files

upstream/xkcp/ holds verbatim files from the SUPERCOP-pinned XKCP tree (supercop-20261018.tar.xz, sha256 9a44c3e6...ac8288), directory k/lib/ (KeccakHash, KeccakSponge, KeccakP-1600 plain-64bits, SP800-185), copied unchanged from algos/kem/round5/r5n13kem0d/upstream/xkcp.
License: CC0 / public domain (XKCP, Keccak Team), plus BSD notice in brg_endian.h. The package expects the XKCP static library `libkeccak.a` and its headers (`libkeccak.a.headers/*`), which its own build system generates; this tree compiles the same sources instead.
NextSSL-authored shims (not upstream): compat/xkcp/config.h, compat/libkeccak.a.headers/*.h.
