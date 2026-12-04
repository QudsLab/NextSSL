# ORIGIN: pc1-256

- source: Alexander Pukall, PC1 cipher 256 bits, https://alexpukall.github.io/pc1/ (pc1-256.zip)
- archive: pc1-256.zip, sha256 42c2cbfc8feadb85dad3b600472810d7e788fb4fbbd3c1a01f64d3a9624f28da
- archive path in the collection: D:\Dev\kat_work\import\dl_unblock\pc1\pc1-256.zip (extracted to D:\Dev\kat_work\import\dl_unblock\x\pc1\p256/pc1-256)
- license: LicenseRef-PC1-Pukall-Free ("free code no restriction to use", keep the author's name; see LICENSE)
- copied verbatim: pc1cod.c (compiled; the cipher functions assemble() and code(), plus a file-encryption main() and fin()), pc1dec.c (not compiled; identical cipher functions, only the loop in main() differs), readme.txt
- the only entry points used are assemble() and fin(); main() is the author's file tool and is removed from the build (see upstream.patches)
- the per-byte feedback loop of main() (key mix before/after the XOR) is expressed in shim.c, with the line references
