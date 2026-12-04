# ORIGIN: blender-512-sha3r1

- package: Blender (Colin Bradbury, Reference Implementation) (SHA-3 competition round-1 submission, 512 digest)
- source URL: https://web.archive.org/web/2012if_/http://csrc.nist.gov/groups/ST/hash/sha-3/Round1/documents/Blender.zip
- file: Blender.zip
- sha256: 6bcab8e03395d39a4b8735e2bb44b562f1c270d5ad80e410c73168f4ea99b5c6
- implementation directory inside the zip: Blender/Reference Implementation
- copied verbatim from the extracted zip (batch 2026-11-29, group sha3r1); local copy: D:\Dev\kat_work\import\dl_unblock\Blender.zip
- license: unknown (package states none)
- note: BlenderUpdate.zip (sha256 d4ed6b548b1d16f6deff59cd16b76fa3e16fbd8617bb8ebb79a512244b6cbbe2) ships only corrected 224 and 384 KAT files and no code; the 224/384 vectors here come from it. Checked 2026-11-29 with a one-off clang-cl harness: the original reference code reproduces the updated vectors, not the first-submission ones (their len-0 vector differs), so the code is unchanged and the update only corrects those KATs. Blender.c compiles a Visual Studio only benchmark (timehash, __cpuid/__rdtsc, never called): the preamble defines both as no-ops so it builds on every compiler. Blender.h defaults Uint32 to `unsigned long` (32 bits on the designers' Windows build, 64 on LP64), the preamble pins it to `unsigned int`. Upstream keeps its state in the global `ss`; the Rust glue serialises calls with a lock.
