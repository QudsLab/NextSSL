# ORIGIN: uea1

- repository: https://github.com/mitshell/CryptoMobile, directory C_alg (commit 0857cbbf140c05c54688bdb2076c25eb8f3ddb89)
- files copied byte-identical: C_alg/Kasumi.c, C_alg/Kasumi.h
- content: code extracted from the ETSI/SAGE specification of the 3GPP algorithms (KASUMI f8/f9 reference code)
- license: NOASSERTION (no license text in the file; ETSI/GSMA terms apply: https://www.gsma.com/security/security-algorithms/)
- note: the reference code keeps its key schedule / state in file-scope globals, so the Rust glue serialises calls with
  a mutex; shim.c runs f8/f9 on zero-padded copies because the reference reads and writes whole words.
