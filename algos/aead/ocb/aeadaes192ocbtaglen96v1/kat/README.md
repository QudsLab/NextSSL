# KAT provenance: aeadaes192ocbtaglen96v1

Vectors in this folder were extracted from the published RFC text by a script (no vector typed by hand, none produced by the code under test).

Source:
- RFC 7253 "The OCB Authenticated-Encryption Algorithm", Appendix A "Sample Results"
  - URL: https://www.rfc-editor.org/rfc/rfc7253.txt
  - sha256: c32892a848c40853a13f2ac087c7a847707a1d9d5d22678c84125954f7e72545
  - downloaded: 2026-11-28 (RFC 7253 is the published standard of the CAESAR OCB v1.1 algorithm; the spec PDF is in collection/caesar-ocb/)

rfc7253.json:
- `iterated`: the RFC's "wider variety of inputs" test for AEAD_AES_192_OCB_TAGLEN96 (K = zeros(KEYLEN-8) || num2str(TAGLEN,8); 128 iterations;
  final OCB-ENCRYPT over the 3*128 collected outputs). `output_hex` is the value printed in the RFC; `c_len` is the length of the collected C
  (22400 / 20864 / 19328 bytes for TAGLEN 128 / 96 / 64; the RFC text says "192" for the middle case, which is a typo for 96).
  The glue's test runs the loop through the public API and compares the final output.
No explicit (N,A,P,C) tuple exists in the RFC for this parameter set; the iterated test is the published known answer.

The RFC's 16 explicit (N,A,P,C) tuples are for TAGLEN128 only and are not used here.
