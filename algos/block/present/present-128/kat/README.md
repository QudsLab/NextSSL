# KAT provenance: present-128

- No vectors. The upstream repository tests only PRESENT with an 80-bit key (test/test_main.c, the four vectors of the paper's appendix). The 128-bit variant has no published vector in the repository, so nothing is replayed (kat.json has an empty list and a note).
- To do: add the 128-bit vectors of ISO/IEC 29192-2 or an independent implementation (e.g. a differential run against another PRESENT-128 code) before lifting the tier.
