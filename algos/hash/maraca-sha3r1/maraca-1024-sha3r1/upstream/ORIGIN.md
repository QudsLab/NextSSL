# ORIGIN: maraca-1024-sha3r1

- package: Maraca, SHA-3 competition round-1 submission by Bob Jenkins (reference implementation, `reference.c`/`reference.h`)
- author page: http://burtleburtle.net/bob/crypto/maraca/ ; local copy D:\Dev\kat_work\import\recheck\w2\maraca (same reference.c as import/dl_unblock/reference.c)
- sha256 reference.c: 4bb8a8d61f53290185f3dced635a7ce89b7f9c57864c387358397841de942975
- sha256 reference.h: 60cb0d313868b3ba4dfde869b30c52c8d49b5648369378cba6f32768dd3e83f1
- copied verbatim; portability fixes are only in upstream.patches (windows.h/GetTickCount benchmark main, `return;` in a non-void function)
- license: public domain per the header comment of reference.c; recorded as NOASSERTION
- digest size 1024 bits: Init() accepts any multiple of 8 up to 1024 bits (native size 1024)
