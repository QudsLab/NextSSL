# tkip: upstream

- Upstream: https://git.w1.fi/hostap.git
- Commit: d945ddd368085f255e68328f2d3b020ceea359af
- License: BSD-3-Clause (LICENSE in this folder)
- Files: `tkip.c` -> `tkip.c`, `wep.c` -> `wep.c`, `crc32.c` -> `crc32.c`. Modified (portability only): `tkip.c`: `static void michael_mic_hdr(` -> `#if 0 /* NextSSL patch: the frame handling is not used */ static void michael_mic_hdr(`, `	*encrypted_len = len + 8 + sizeof(mic) + 4; 	return crypt; } ` -> `	*encrypted_len = len + 8 + sizeof(mic) + 4; 	return crypt; } #endif `; `wep.c`: `static int try_wep(` -> `#if 0 /* NextSSL patch: WEP frame handling is not used */ static int try_wep(`, `return plain; } ` -> `return plain; } #endif `.
- Algorithm: TKIP of IEEE 802.11 (WPA): key mixing, Michael MIC, CRC-32 and RC4. Spec: https://doi.org/10.1109/IEEESTD.2012.6178212
- Byte order: the byte arrays are passed to the upstream functions as they are
- WPA-TKIP is broken and deprecated.
