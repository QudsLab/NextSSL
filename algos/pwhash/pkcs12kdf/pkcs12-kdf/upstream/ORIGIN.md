# ORIGIN: pkcs12-kdf

- repository: https://github.com/randombit/botan
- commit: ed2948428f5dfcd893e251d0ba44954b135756cf (Botan 3.14.1)
- license: BSD-2-Clause (LICENSE = license.txt, verbatim)
- botan_all.cpp / botan_all.h: amalgamation from the upstream configure.py (no edits):
  `configure.py <botan>\configure.py --amalgamation --minimized-build --enable-modules=pkcs12_kdf,sha1,sha2_32,sha2_64 --os=none --cpu=generic --cc=clang --without-documentation --build-targets=static --with-build-dir=D:/Dev/kat_work/dl4/botan_amal/pkcs12-kdf/b --prefix=D:/Dev/kat_work/dl4/botan_amal/pkcs12-kdf/inst --no-install-python-module`
- sha256 botan_all.cpp: 3cc853a0085b90fef7ee0e8215e8c471425a68385d11affca45ff2056edacc19
