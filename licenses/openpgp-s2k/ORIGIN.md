# ORIGIN: openpgp-s2k

- repository: https://github.com/randombit/botan
- commit: ed2948428f5dfcd893e251d0ba44954b135756cf (Botan 3.14.1)
- license: BSD-2-Clause (LICENSE = license.txt, verbatim)
- botan_all.cpp / botan_all.h: amalgamation from the upstream configure.py (no edits):
  `configure.py <botan>\configure.py --amalgamation --minimized-build --enable-modules=pgp_s2k,sha2_32,sha2_64,sha1 --os=none --cpu=generic --cc=clang --without-documentation --build-targets=static --with-build-dir=D:/Dev/kat_work/dl4/botan_amal/openpgp-s2k/b --prefix=D:/Dev/kat_work/dl4/botan_amal/openpgp-s2k/inst --no-install-python-module`
- sha256 botan_all.cpp: 3c149c6138aba9bdaf09477456977d57aacbbb5e4a08d3a209497475a9842c17
