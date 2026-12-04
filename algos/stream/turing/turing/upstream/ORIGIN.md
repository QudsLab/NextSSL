# ORIGIN: turing

- source: Qualcomm Turing stream cipher reference package (Turing.tgz), Copyright C 2002 Qualcomm Inc., written by Greg Rose
- archive: Turing.tgz, sha256 81b0282e6c1d3853ea78cb7df273d621b9be73b4891df9deaf60a45578231cf8
- archive path in the collection: D:\Dev\kat_work\import\dl_unblock\Turing.tgz (extracted to D:\Dev\kat_work\import\dl_unblock\x\turing)
- license: LicenseRef-Qualcomm-Turing (BSD-style with attribution clauses, see LICENSE; the license text is the block inside Turing.h)
- copied verbatim: Turing.h, TuringRef.c (reference implementation), TuringSbox.h, QUTsbox.h, TuringMultab.h
- not copied: TuringFast.c, TuringTab.c, TuringLazy.c (optimised variants, same cipher), TuringTest.c, hexlib.c, hexlib.h (test harness; its vectors are in kat/kat.json)
- note: Turing.h declares `typedef unsigned long WORD`, the code assumes 32 bits. compat/nextssl_pre.h pre-defines the TURING_H guard and supplies the same header with `WORD` as uint32_t (ours, only that typedef changes).
