# ORIGIN: lightsaber-r3

- package: SABER round 3 (NIST PQC round 3 submission, final)
- source URL: https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/Saber-Round3.zip
- file: Saber-Round3.zip
- sha256: dcc1df14f3dfc12583a37e44211b93893dc83e1ae03241194410c8673c9ae31d
- directory: SABER_KEM (Round 3)/Reference_Implementation_KEM (copied verbatim, files reachable from the build sources; rng.c is not used, randombytes comes from shim.c)
- parameter set: LightSaber (SABER_L = 2). The reference code selects the security level by editing the `#define SABER_L` line of SABER_params.h ("Change this for different security strengths"); upstream/ stays byte-identical to the package (default SABER_L 3 = Saber), and for the other levels build.rs applies that one-line edit to a copy (upstream.patches).
- license: NOASSERTION (the package ships no license file)
