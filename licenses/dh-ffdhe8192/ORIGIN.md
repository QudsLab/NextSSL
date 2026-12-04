# ORIGIN: dh-ffdhe8192

- repository: https://github.com/randombit/botan
- commit: ed2948428f5dfcd893e251d0ba44954b135756cf (Botan 3.14.1)
- license: BSD-2-Clause (LICENSE = license.txt, verbatim)
- botan_all.cpp / botan_all.h: Botan's amalgamation from its own configure.py (no edits):
  `configure.py <botan>\configure.py --amalgamation --minimized-build --enable-modules=dh,dl_group,hmac_drbg,hmac,sha2_64 --os=none --cpu=generic --cc=clang --without-documentation --build-targets=static --with-build-dir=D:/Dev/kat_work/dl4/botan_amal/dh-ffdhe8192/b --prefix=D:/Dev/kat_work/dl4/botan_amal/dh-ffdhe8192/inst --no-install-python-module`
- sha256 botan_all.cpp: 8c38e3fe03718b0776b713e0320e5dee6331a9e82494af4aec44c5dfdc756b1f
