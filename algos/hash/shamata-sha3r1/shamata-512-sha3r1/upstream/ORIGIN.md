# ORIGIN: shamata-512-sha3r1

- package: SHAMATA (SHAMATA Tubitak UEKAE) (SHA-3 competition round-1 submission, 512 digest)
- source URL: https://web.archive.org/web/2012if_/http://csrc.nist.gov/groups/ST/hash/sha-3/Round1/documents/SHAMATA.zip
- file: SHAMATA.zip
- sha256: 62f56b7c39a72b8f883882e8a792b990ac4375d231b9b2aada2c075b388b8b31
- implementation directory inside the zip: SHAMATA Tubitak UEKAE/Reference Implementation
- copied verbatim from the extracted zip (batch 2026-11-29, group sha3r1)
- license: unknown (package states none)
- note: The upstream Hash() leaks its malloc'd state on every call, so shim.c drives Init/Update/Final on a stack state instead.
