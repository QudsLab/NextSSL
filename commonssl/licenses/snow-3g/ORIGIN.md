# ORIGIN: snow-3g

- repository: https://github.com/mitshell/CryptoMobile, directory C_alg (local clone clones2/mitshell__CryptoMobile; commit 0857cbbf140c05c54688bdb2076c25eb8f3ddb89)
- files copied byte-identical: C_alg/SNOW_3G.c, C_alg/SNOW_3G.h
- content: code extracted from the ETSI/SAGE specification of the 3GPP UEA2/UIA2 algorithms (SNOW 3G Specification v1.1, annex 4; UEA2/UIA2 v2.1 annex 4)
- license: NOASSERTION (no license text in the file; ETSI/GSMA terms apply: https://www.gsma.com/security/security-algorithms/)
- note: the reference code keeps the LFSR/FSM state in file-scope globals, so the Rust glue serialises calls with a mutex.
