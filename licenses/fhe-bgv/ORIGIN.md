upstream: https://github.com/microsoft/SEAL
commit: 61cc4c779e4fac2ef13f8d3daab716298d345e2e
license: MIT (upstream/LICENSE)
language: c++
files: native/src/seal/*.{cpp,h} and native/src/seal/util/*.{c,cpp,h}, verbatim. Not copied: native/src/seal/c (C
export layer), bench, examples, tests, CMake files. The optional dependencies (zlib, Zstandard, HEXL, GSL) are off.
Used here for BGV (scheme_type::bgv); the planned row names OpenFHE, which is not the source.
