# libtommath 1.3.0 (verbatim)

- Source: https://github.com/libtom/libtommath/releases/download/v1.3.0/ltm-1.3.0.tar.xz
- sha256: 296272d93435991308eb73607600c034b558807a07e829e751142e65ccfa9d08
- License: Unlicense / public domain (LICENSE)
- Copied: all bn_*.c and tommath*.h, byte-identical. bn_deprecated.c is copied but not compiled.
- Symbol renaming is done by glue/nextssl_ltm_rename.h (force-included), never by editing these files.
- Regenerate: python -I _scratch_bignum/make_bignum.py (staging)
