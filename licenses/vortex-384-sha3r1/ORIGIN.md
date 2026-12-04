# ORIGIN: vortex-384-sha3r1

- package: Vortex (update of 2009, Reference_Implementation) (SHA-3 competition round-1 submission, 384 digest)
- source URL: https://web.archive.org/web/2012if_/http://csrc.nist.gov/groups/ST/hash/sha-3/Round1/documents/VortexUpdate.zip
- file: VortexUpdate.zip
- sha256: 2fb9aefc5ec4c08b662ccbef528ac97f3faff216fa993a1a2cf7121f1dd90b43
- implementation directory inside the zip: VortexUpdate/Reference_Implementation/SHA3_vortex
- copied verbatim from the extracted zip (batch 2026-11-29, group sha3r1)
- license: unknown (package states none)
- note: The update (VortexUpdate.zip, changelist.txt) fixes the 384/512 block offset (&data[64]) and sets the default parameters to 10 rounds, integer multiplication (KAT set 10_round_integer); it is the version wired. The first submission (Vortex.zip, sha256 3c963a17f586d7d5f8ac214c6e031c18c54ca09fd46fed55e7349288b11f113e, 3 rounds carryless) is NOT wired. Upstream keeps all tunable state in globals (the Rust glue serialises calls with a lock) and leaks 96 bytes per Hash() call (first ta_tb_* malloc in generate_constants is overwritten); shim.c frees the rest. boolean_t is renamed by the force-included preamble (int_types.h typedefs it, macOS system headers do too). build.rs adds -fno-strict-aliasing (upstream type-puns uint8_t buffers as uint64_t).
