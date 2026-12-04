# ORIGIN: spectralhash-224-sha3r1

- package: Spectral Hash (update of 2009, REFERENC) (SHA-3 competition round-1 submission, 224 digest)
- source URL: https://web.archive.org/web/2012if_/http://csrc.nist.gov/groups/ST/hash/sha-3/Round1/documents/SpectralHashUpdate.zip
- file: SpectralHashUpdate.zip
- sha256: 4112eeb91dbbbbc6baf0c662061917fbd25b309888e1d230badb178600789b70
- implementation directory inside the zip: SpectralHash/REFERENC
- copied verbatim from the extracted zip (batch 2026-11-29, group sha3r1)
- license: unknown (package states none)
- note: The 2009 update (SpectralHashUpdate.zip, see its CHANGES) fixes the DFT loops and the initial P swaps in shash.c and is the version wired; the first submission (Spectral_Hash.zip, sha256 d36e128614dfab4493a2e88ab34d1216e5f0cb90d137dbb8a4fc055800da39e5) is NOT wired. Upstream names SHASH.C/SHASH.H are copied as shash.c/shash.h (the source includes the lowercase name shash.h; Linux is case sensitive). Max input is limited to 2^31-1 bits by the upstream `long int` length.
