# KAT provenance: aes-128-cbc-cs1

Vectors were extracted by script from the published RFC text (no vector typed by hand, none produced by the crate under test).

Sources:
- RFC 3962 appendix B, "Some test vectors for CBC with ciphertext stealing" (6 vectors, AES-128, zero IV)
  - URL: https://www.rfc-editor.org/rfc/rfc3962.txt
  - sha256: 1a6bf9edff650f92e8c5f85a450335c168545169bfdd51977393d15a6932f1f0
  - downloaded: 2026-11-28

Derivation (CS1): RFC 3962 publishes CS3 only (last two blocks always swapped: C_n || C*_(n-1)). NIST SP 800-38A
Addendum defines CS1 as C*_(n-1) || C_n and CS2 as the CS3 order when the last block is partial and the CS1 order
(= plain CBC) when it is complete. The six aes-128-cbc-cs1 expected values are the published ciphertexts reordered that way by
the generator script, so no implementation produced them. A CS1/CS2 vector from an independent implementation (for
example Botan or OpenSSL test data) is still welcome.
