# ORIGIN: newdes-scott-1996

- source: Robert Scott, "Revision of NEWDES", sci.crypt, 2 Mar 1996 (Message-ID <4hafm9$r51@condor.ic.net>)
- copy used: https://ftp.nic.funet.fi/pub/crypt/cryptography/symmetric/newdes/newdes.txt , sha256 a426ceb3e04cf173250499151f5e3e3bdb8d9349f69536e380384eb6f897daa0 (7012 bytes), local file D:/Dev/kat_work/wire12/legacy/x/funet/funet-newdes/newdes.txt
- upstream/newdes.c: the C code block of that post, lines 78-154 of the file (from "/* newdes.c  -  Revised 3-2-96 ..." up to, not including, "/* Notes:"), copied byte for byte (line endings normalised to LF).
- license: the code header says "Released to the public domain by Robert Scott"; no license file exists, SPDX recorded as NOASSERTION, owner decides.
- note: third-party hosted copy of a Usenet post, not a signed release. The code is K&R C relying on unsigned `char` (build.rs passes -funsigned-char / /J, no source edit).
