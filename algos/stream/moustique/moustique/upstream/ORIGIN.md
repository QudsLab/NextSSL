# moustique: upstream

- Upstream: https://www.ecrypt.eu.org/stream/p2ciphers/mosquito/mosquito_p2source.zip
- Sha256: d1350acf3aa4efa89b0a43b9d566bad4291d06482c252630815ab18bec96d0c7
- License: NOASSERTION: no separate license file in the upstream
- Files: `ecrypt-Moustique_cipher.c` -> `ecrypt-Moustique_cipher.c`, `ecrypt-Moustique_cipher.h` -> `ecrypt-Moustique_cipher.h`. Not modified.
- Algorithm: Moustique (eSTREAM phase 3), self-synchronizing stream cipher, 96-bit key, 104-bit IV. Spec: https://www.ecrypt.eu.org/stream/moustique.html
- Byte order: the byte arrays are passed to the upstream functions as they are
