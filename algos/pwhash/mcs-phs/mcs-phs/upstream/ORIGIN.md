# ORIGIN: mcs-phs

- package: Password Hashing Competition submission MCS_PHS-v2 (MCS_PSW with MCSSHA-8, Mikhail Maslennikov)
- source URL: https://password-hashing.net/submissions/MCS_PHS-v2.tar.gz
- sha256: 6ab9731832aa55a8c36a7d1ed5ba3a83fad4b4f067acf409d4084d25fae59c3e
- copied verbatim: MCS_PHS/code/{mcs_psw/mcs_psw.cpp, mcs_psw/mcs_psw.h, mcssha8/mcssha8.cpp, mcssha8/mcssha8.h, mcssha8/mcssha8_macros.h}
- license: NOASSERTION (none in the package)
- the Windows-only types used by mcs_psw.cpp (windows.h: DWORD, BYTE, NTE_*, ERROR_*) are served by compat/windows.h (NextSSL glue)
