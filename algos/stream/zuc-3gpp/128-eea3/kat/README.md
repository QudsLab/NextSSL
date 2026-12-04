# KAT provenance: 128-eea3

- Source: GSMA/3GPP "Specification of the 3GPP Confidentiality and Integrity Algorithms 128-EEA3 & 128-EIA3, Document 3: Implementor's Test Data" v1.1, section 4 (128-EEA3 test sets 1-5).
- URL: https://www.gsma.com/solutions-and-impact/technologies/security/wp-content/uploads/2019/05/eea3eia3testdatav11.pdf
- sha256 of the PDF used: `65b461c84daac4f9c7e831b739ca33792e25fdcbcf67e2e6befa60e4a58eea82` (downloaded 2026-11-28; text extracted with pdftotext -layout)
- nonce_hex = COUNT (4 bytes big-endian) || BEARER (1 byte, 0..31) || DIRECTION (1 byte, 0 or 1).
- Only whole bytes are compared: `data_hex`/`out_hex` hold floor(bit_length/8) bytes. Sets 1, 3, 4 and 5 have a trailing partial byte
  (193, 1570, 2798, 4019 bits) that the byte API cannot express; it is dropped, never padded. The keystream is positional, so the
  kept prefix is a valid test.
- Independent of the upstream crate: the crate's own tests cite the same document, but these values were taken from the PDF.
