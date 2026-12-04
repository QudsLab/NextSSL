# KAT provenance: siphash-1-3

The authors' repository (veorq/SipHash vectors.h) ships vectors for SipHash-2-4 only. These 1-3 tags were produced with OpenSSL 3.5.6 `openssl mac -macopt c-rounds:1 -macopt d-rounds:3 -macopt size:N SipHash` (independent implementation; key 00..0f, message 00..(n-1), n=0..63, 8 and 16 byte tags). The same OpenSSL procedure reproduces all 128 authors' SipHash-2-4 vectors (see ../../siphash/siphash-4-8/kat/README.md, script kat_work/sip_ossl.sh), which validates the method. Generator: kat_work/dl3/_gen/sip13.py.
