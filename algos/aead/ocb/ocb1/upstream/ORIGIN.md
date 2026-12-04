# ORIGIN: ocb1

- source: OCB-AES reference code v0.9 (1 April 2000), Ted Krovetz (tdk@acm.org), based on the NIST submission "OCB Mode" by Phillip Rogaway (with Bellare, Black, Krovetz). OCB version 1, no associated data.
- archive: ocb-ref.tar, sha256 af77ec16ab13553b7f2fa6eb6575479f46478ccf87e93a2836fa76ae9ba2e183
- archive path in the collection: D:\Dev\kat_work\import\dl_unblock\ocb-ref.tar (extracted to D:\Dev\kat_work\import\dl_unblock\x\ocb1)
- license: LicenseRef-OCB-Reference-v0.9 (ocb.h: "freely available, and may be modified"; retain authorship; OCB mode itself was patent pending, see Rogaway's OCB patent notices). The bundled Rijndael code is public domain.
- copied verbatim: ocb.c, ocb.h, rijndael-alg-fst.c, rijndael-alg-fst.h (AES-128, AES_KEY_BITLEN default of ocb.h)
- not copied: ocb_main.c, pmac_main.c (test drivers, not compiled), Makefile
- ocb_main.c prints test vectors but holds no fixed expected values; the package therefore ships no KAT.
