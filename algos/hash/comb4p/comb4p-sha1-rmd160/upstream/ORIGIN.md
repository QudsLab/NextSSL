# ORIGIN: comb4p-sha1-rmd160

- repository: https://github.com/randombit/botan
- commit: ed2948428f5dfcd893e251d0ba44954b135756cf (Botan 3.14.1)
- license: BSD-2-Clause (LICENSE = license.txt, verbatim)
- botan_all.cpp / botan_all.h: amalgamation from the upstream configure.py (no edits):
  `configure.py <botan>\configure.py --amalgamation --minimized-build --enable-modules=comb4p,sha1,rmd160 --os=none --cpu=generic --cc=clang --without-documentation --build-targets=static --with-build-dir=D:/Dev/kat_work/dl4/botan_amal/comb4p-sha1-rmd160/b --prefix=D:/Dev/kat_work/dl4/botan_amal/comb4p-sha1-rmd160/inst --no-install-python-module`
- sha256 botan_all.cpp: 5eaa9a5ec6f11b49610cbca2e4fdc6efb1ba61729e82f98c00768a07cf7ed5d9
