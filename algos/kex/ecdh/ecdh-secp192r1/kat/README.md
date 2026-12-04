# KAT provenance: ecdh-secp192r1

`rfc5114-a4.json` was extracted by script (D:\Dev\kat_work\import\scripts\libecc_ecdh_gen.py) from the published test data;
nothing typed by hand, nothing produced by libecc.

- RFC 5114 appendix A.4 (192-bit Random ECP Group, the secp192r1 / NIST P-192 curve of RFC 5114 section 2.4)
  - URL: https://www.rfc-editor.org/rfc/rfc5114.txt
  - sha256: 7fde6217be0cf9c036e755fda502ef8345dbd7c274e8fa87ca87c69b8e4ce25b
  - downloaded 2026-11-28
- Both directions are replayed (dA with Q_B and dB with Q_A, shared secret x_Z), and both public keys are derived from the private scalars.
- No Wycheproof file exists for secp192r1, so there is no rejection corpus for this curve: the validation tests in glue.rs cover bad lengths, zero/out-of-range scalars, a point off the curve and a bad tag byte.
