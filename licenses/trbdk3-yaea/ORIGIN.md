# trbdk3-yaea: upstream

- Upstream: https://www.ecrypt.eu.org/stream/ciphers/trbdk3/trbdk3source.zip
- Sha256: 0aa9afba8f5725fba16e26cb3f1c6c4bae715335ba8b94ed0dc1eb6152e9d482
- License: NOASSERTION: no separate license file in the upstream
- Files: `Neural/Core.cpp` -> `Core.cpp`, `Neural/Core.h` -> `Core.h`, `Neural/Encrypt.cpp` -> `Encrypt.cpp`, `Neural/standards.cpp` -> `standards.cpp`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: TRBDK3 YAEA (eSTREAM phase 1), 512-node network, the key is the wiring (1728 bytes), no nonce. Spec: https://www.ecrypt.eu.org/stream/trbdk3yaea.html
- Byte order: 1536 node numbers of 9 bits, first bit = most significant; the order of the upstream key file
- The upstream never sets the first state of the network (uninitialised memory); it is all zero here. The upstream writes the key as decimal text; here it is packed. No published vector was found.
