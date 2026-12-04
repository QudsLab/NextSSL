# ORIGIN: NTL 11.5.1

- https://libntl.org/ntl-11.5.1.tar.gz, sha256 210d06c31306cbc6eaf6814453c56c776d9d8e8df36d74eb306f6a523d1c6a8a
- License: LGPL-2.1-or-later (LICENSE = doc/copying.txt)
- include/NTL and the library sources listed as SRC in src/mfile, byte-identical (config.h is the distributed default)
- compat/NTL/mach_desc_lp64.h: output of the package's own src/MakeDesc on x86-64 Linux; compat/NTL/mach_desc_32.h:
  the package's src/mach_desc.win (32-bit long: Windows and wasm32)
- src_platform/GetTime1.cpp, GetTime4.cpp, GetPID1.cpp, GetPID2.cpp: byte-identical from the same tarball (src/). The package copies one of them to GetTime.cpp / GetPID.cpp at setup time; build.rs picks GetTime1+GetPID1 on Unix, GetTime4+GetPID2 elsewhere.
