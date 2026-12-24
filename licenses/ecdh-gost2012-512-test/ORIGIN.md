# ORIGIN: ecdh-gost2012-512-test

- repository: https://github.com/ANSSI-FR/libecc
- commit: 059972c47c0c37b3a2557961210073b18d324ce6
- license: dual BSD-2-Clause / GPL-2.0 (BSD-2-Clause used)
- copied verbatim from the pinned clone (the src/ subset needed for ECC CDH, this curve and SHA-256; the whole curves/known header set, which curves_list.h includes unconditionally)
- src/ecdh/ecccdh.c: https://raw.githubusercontent.com/ANSSI-FR/libecc/059972c47c0c37b3a2557961210073b18d324ce6/src/ecdh/ecccdh.c sha256 5bb0f023a4bef0be6c786b514a7e21856499a1d93c8928be05a2a3ff9687d1ef, downloaded 2026-11-28
- the rest of the tree is the same verbatim copy the sibling crate libecc-ecfsdsa-brainpoolp256r1-sha256 carries (src/sig/ecfsdsa.c and SHA-256 stay compiled only because libecc's scheme table needs one signature scheme and one hash)
