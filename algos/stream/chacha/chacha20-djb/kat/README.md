# KAT provenance: chacha20-djb

- rfc8439-as-djb.json: the RFC 8439 Appendix A.2 vectors copied from `algos/stream/chacha/chacha20/kat/rfc8439.json` (parsed there from https://www.rfc-editor.org/rfc/rfc8439.txt).
- Only vectors whose 96-bit nonce starts with 4 zero bytes are used; the DJB nonce is the remaining 8 bytes and `offset` = initial_counter * 64 bytes of keystream skipped. This is the documented equivalence between the IETF layout and Bernstein's layout for block counters below 2^32.
- No value was produced by NextSSL code or by the crate under test.
- Not covered: block counters above 2^32 (where the DJB and IETF layouts differ); no published vector was found locally.
