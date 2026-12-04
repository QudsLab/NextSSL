# ORIGIN: bcrypt-pbkdf

- repository: https://github.com/randombit/botan
- commit: ed2948428f5dfcd893e251d0ba44954b135756cf (Botan 3.14.1)
- license: BSD-2-Clause (LICENSE = license.txt, verbatim)
- botan_all.cpp / botan_all.h: amalgamation from the upstream configure.py (no edits):
  `configure.py <botan>\configure.py --amalgamation --minimized-build --enable-modules=bcrypt_pbkdf,sha2_64,blowfish --os=none --cpu=generic --cc=clang --without-documentation --build-targets=static --with-build-dir=D:/Dev/kat_work/dl4/botan_amal/bcrypt-pbkdf/b --prefix=D:/Dev/kat_work/dl4/botan_amal/bcrypt-pbkdf/inst --no-install-python-module`
- sha256 botan_all.cpp: f3b293dad71fd090a3d8a8b363be9132770d8e7855fba7f8042ef5a1e18bc31a
