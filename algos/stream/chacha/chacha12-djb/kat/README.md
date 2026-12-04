# KAT provenance: chacha12-djb

- djb-layout.json: the vectors of `algos/stream/chacha/chacha12/kat/strombergson.json` (Crypto++ TestVectors/chacha.txt at commit 5873a73a231c95771f5bbf3466a484952fb22780, whose own source is the draft-strombergson ChaCha test vectors and the DJB reference), with the 8-byte DJB IV kept (the leading 4 zero bytes of the IETF-layout nonce removed).
- Independent of the C code under test. Not yet run (no cargo in the import batch).
