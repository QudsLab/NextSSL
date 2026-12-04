# KAT provenance: michael-mic

- source: https://raw.githubusercontent.com/torvalds/linux/v6.12/crypto/testmgr.h, `michael_mic_tv_template` (lines 34862-34905), sha256 7fa11cab8d25cbe4309b512c48e62a2d3f3a50d2f6ae8463a388282b11533deb
- 6 vectors, extracted from the C initialisers by script (not typed): keys chain (each key is the previous tag) over the messages "", "M", "Mi", "Mic", "Mich", "Michael", the sequence of IEEE 802.11i-2004 Annex H.2.
- the kernel test table is data kept next to, but separate from, the code under test (crypto/michael_mic.c); the IEEE document itself is paywalled and was not fetched.
- a wider independent check (e.g. hostap or Wireshark TKIP captures) is still open.
