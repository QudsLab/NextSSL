# ORIGIN: dh-ffdhe4096

- repository: https://github.com/randombit/botan
- commit: ed2948428f5dfcd893e251d0ba44954b135756cf (Botan 3.14.1)
- license: BSD-2-Clause (LICENSE = license.txt, verbatim)
- botan_all.cpp / botan_all.h: Botan's amalgamation from its own configure.py (no edits):
  `configure.py <botan>\configure.py --amalgamation --minimized-build --enable-modules=dh,dl_group,hmac_drbg,hmac,sha2_64 --os=none --cpu=generic --cc=clang --without-documentation --build-targets=static --with-build-dir=D:/Dev/kat_work/dl4/botan_amal/dh-ffdhe4096/b --prefix=D:/Dev/kat_work/dl4/botan_amal/dh-ffdhe4096/inst --no-install-python-module`
- sha256 botan_all.cpp: e38bd21c69f43e5a8f1412c51a9c9c0f825537188aa090b2421ad1d597785f94
