# ORIGIN: dh-modp6144

- repository: https://github.com/randombit/botan
- commit: ed2948428f5dfcd893e251d0ba44954b135756cf (Botan 3.14.1)
- license: BSD-2-Clause (LICENSE = license.txt, verbatim)
- botan_all.cpp / botan_all.h: Botan's amalgamation from its own configure.py (no edits):
  `configure.py <botan>\configure.py --amalgamation --minimized-build --enable-modules=dh,dl_group,hmac_drbg,hmac,sha2_64 --os=none --cpu=generic --cc=clang --without-documentation --build-targets=static --with-build-dir=D:/Dev/kat_work/dl4/botan_amal/dh-modp6144/b --prefix=D:/Dev/kat_work/dl4/botan_amal/dh-modp6144/inst --no-install-python-module`
- sha256 botan_all.cpp: 6e94ed461f02df141055e322a03c329bb6d5c50bff78b4023be991e7268a1598
