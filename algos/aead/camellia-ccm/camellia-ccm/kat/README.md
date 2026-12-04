# KAT provenance: camellia-ccm

Vectors in this folder were extracted from the published RFC text by a script (no vector typed by hand, none produced by the crates under test).

Source:
- RFC 5528, section 4.2 "Camellia-CCM", Packet Vectors #1 to #24 (Camellia-128, 13-octet nonce, L=2)
  - URL: https://www.rfc-editor.org/rfc/rfc5528.txt
  - sha256: 3477959e97dcadfdd78abfd106f3e9bd94dd4a40bdec279b77d84e89e83760b9
  - downloaded: 2026-11-28

rfc5528.json: `vectors` = the 12 packet vectors with an 8-octet tag (#1-#6, #13-#18), `vectors_tag10` = the 12 with a
10-octet tag (#7-#12, #19-#24). `ct_hex` = ciphertext || tag; `aad_hex` = the cleartext header octets of the packet.
The extraction script checked that every packet's encrypted output starts with its cleartext header and that the
length equals input length + tag length.
