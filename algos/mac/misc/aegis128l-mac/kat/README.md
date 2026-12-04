# KAT provenance: aegis128l-mac

- source: draft-irtf-cfrg-aegis-aead-18, appendix A.8.1 (AEGISMAC-128L Test Vector), https://www.ietf.org/archive/id/draft-irtf-cfrg-aegis-aead-18.txt
- local copy: D:\Dev\kat_work\p2b\dl\draft-aegis.txt, sha256 e32948d3aea77152b944122f4945c192c43edff33f4c2eb9d69124323cda2ca9
- the draft gives one vector (data = 00..22, 35 bytes) with a 128-bit and a 256-bit tag; both are in draft-aegismac.json
- independent of the crate under test (the crate's own tests use different data)
