# ORIGIN: pc1-128

- source: Alexander Pukall, PC1 cipher 128 bits, https://alexpukall.github.io/pc1/ (pc1-128.zip)
- archive: pc1-128.zip, sha256 6f6719c5f8cb4fc7ed100cd9a293938e37eb72ac8445ef7118c21912e3b1e9e7
- archive path in the collection: D:\Dev\kat_work\import\dl_unblock\pc1\pc1-128.zip (extracted to D:\Dev\kat_work\import\dl_unblock\x\pc1\p128)
- license: LicenseRef-PC1-Pukall-Free ("free code no restriction to use", keep the author's name; see LICENSE)
- copied verbatim: pc1cod128.c (compiled; the cipher functions assemble() and code(), plus a file-encryption main() and fin()), pc1dec128.c (not compiled; identical cipher functions, only the loop in main() differs), readme.txt
- the only entry points used are assemble() and fin(); main() is the author's file tool and is removed from the build (see upstream.patches)
- the per-byte feedback loop of main() (key mix before/after the XOR) is expressed in shim.c, with the line references
