# ORIGIN: ecoh-384-sha3r1

- package: ECOH (Elliptic Curve Only Hash, Reference_Implementation) (SHA-3 competition round-1 submission, 384 digest)
- source URL: https://web.archive.org/web/2012if_/http://csrc.nist.gov/groups/ST/hash/sha-3/Round1/documents/ECOH.zip
- file: ECOH.zip
- sha256: bd90c59186707e577c2390df926b0d7a9b55940c9a1ffdadc9ec589f979a8fc0
- implementation directory inside the zip: ECOH/Reference_Implementation
- copied verbatim from the extracted zip (batch 2026-11-29, group sha3r1); local copy: D:\Dev\kat_work\import\dl_unblock\ECOH.zip
- license: unknown (package states none)
- note: ECOHUpdate.zip (sha256 57701377eaf8cdecba27b53b80065dc36d2f49b55dfbb33526458dacc3e5f9ac) only merges the Optimized_32bit/Optimized_64bit sources and leaves the reference code unchanged, so the original package is wired and the update is not used. Self-contained C (curve constants in ecoh.param.c), no bignum library. The preamble defines _x64_ (64-bit limbs, the variant of the *.64.txt KAT files; plain unsigned long long, so it also builds on 32-bit targets). compat/memory.h (ours) maps the non-standard <memory.h> to <string.h>.
