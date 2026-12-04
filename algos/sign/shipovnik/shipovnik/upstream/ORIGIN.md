# ORIGIN: shipovnik

- package: Shipovnik (TC26 post-quantum signature, Stern identification + Fiat-Shamir), QApp/Kryptonite
- source URL: https://github.com/QAPP-tech/shipovnik_tc26
- commit: a9139ef6178a6dfebac3ae328817a361f0e85256
- copied verbatim: include/, src/ (src/randombytes.c kept but NOT compiled: it reads a file; shim.c supplies randombytes),
  streebog/ (GOST R 34.11-2012 reference path, only the files the build needs; streebog/LICENSE is its own BSD-2 text)
- license: BSD-2-Clause (upstream/LICENSE QApp 2023; upstream/streebog/LICENSE Alexey Degtyarev 2013)
