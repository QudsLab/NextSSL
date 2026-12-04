# ORIGIN: chacha12 (D. J. Bernstein, chacha-ref.c version 20080118, public domain)

- repo: https://github.com/nsacyber/simon-speck-supercop (a SUPERCOP snapshot)
- commit: 5bba85c3094029eb73b7077441e5c6ea2f2cb1c6
- files copied verbatim (git show HEAD:<path>):
  - crypto_stream/chacha12/e/ref/e/chacha.c, e/ecrypt-sync.h, implementors
  - include/ecrypt-config.h, include/ecrypt-portable.h, include/ecrypt-machine.h (eSTREAM portability headers as shipped by that snapshot)
  - LICENSE.md (as LICENSE): covers the repo's own work; the chacha.c header says "Public domain" (D. J. Bernstein).
- layout: ChaCha12, 256-bit key (ECRYPT keysetup with 256 bits), 64-bit IV (words 14-15), 64-bit block counter (words 12-13) from 0.
