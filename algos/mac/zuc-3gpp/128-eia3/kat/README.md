# KAT provenance: 128-eia3

- Source: intel-ipsec-mb `test/kat-app/vectors/zuc_eia3_128_test.json` at https://github.com/intel/intel-ipsec-mb commit 5fd2d10fa27f18fb3c1ba69dd297fd1c265eaec4; its test group names 3GPP TS 35.222 as the source. 3 vectors, all whole bytes.
- Intel's `iv` is COUNT (as a native little-endian uint32, see test/kat-app/zuc_eia3_nia6_test.c `zuc_eia3_128_set_params`) || BEARER || DIRECTION; here COUNT is written big-endian, the layout of this crate and of 128-eea3.
- The GSMA Implementor's Test Data EIA3 sets 1-5 have bit lengths that are not whole bytes (1, 90, 577, 2079, 5670 bits); the byte API cannot express them, so they are not used.
