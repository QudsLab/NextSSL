# ORIGIN: ansi-x919-mac

- repository: https://github.com/randombit/botan
- commit: ed2948428f5dfcd893e251d0ba44954b135756cf (Botan 3.14.1)
- license: BSD-2-Clause (LICENSE = license.txt, verbatim)
- botan_all.cpp / botan_all.h: amalgamation from the upstream configure.py (no edits):
  `configure.py <botan>\configure.py --amalgamation --minimized-build --enable-modules=x919_mac,des --os=none --cpu=generic --cc=clang --without-documentation --build-targets=static --with-build-dir=D:/Dev/kat_work/dl4/botan_amal/ansi-x919-mac/b --prefix=D:/Dev/kat_work/dl4/botan_amal/ansi-x919-mac/inst --no-install-python-module`
- sha256 botan_all.cpp: 34e3ac6bac0e89855b19055830d2062aea9f04afb1886dcead8c3a55a931cffb
