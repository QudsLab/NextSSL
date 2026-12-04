# KAT provenance: tuplehash128

- Source: NIST SP 800-185 examples, `TupleHash_samples.pdf`, samples 1-3 (security strength 128).
- URL: https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/TupleHash_samples.pdf
- sha256 of the PDF used: `7d4491c28e6dcf4751975e6f15ec73c8b4a676a3b653d524e7561e3141cc6465` (downloaded 2026-11-28; text via pdftotext -layout; "Outval" blocks)
- `msg_hex` is the tuple's strings concatenated, `params.lens_hex` their lengths (4-byte big-endian), `params.custom_hex` the string S
  ("My Tuple App" for samples 2, 3, 5, 6), `params.out_len` = 32 bytes as requested by the sample.
- Only these three vectors are published by NIST for this function. The default path (no `lens`: whole message = a 1-tuple)
  uses the same code with one item; it has no separate published vector.
- Independent of the upstream crate (NIST's own examples).
