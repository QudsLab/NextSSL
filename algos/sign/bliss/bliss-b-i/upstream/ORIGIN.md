# Origin

strongSwan, https://github.com/strongswan/strongswan commit 0a5f23d91f72c3fcabd00b9db9a4ac6dbaf7bf13,
`src/libstrongswan/`: plugins/bliss, math/libnttfft, plugins/mgf1 (XOF), plugins/sha1, plugins/sha2, and the
interface headers they include. Verbatim; paths below `src/libstrongswan/` are kept. License GPL-2.0-or-later
(file headers; text in LICENSE, strongSwan's notes in LICENSE.strongswan).

Ours, outside upstream/: compat/ (stand-ins for library.h and utility headers), stubs.c (hasher, XOF, RNG and
settings lookup) and shim_priv.c / shim_pub.c (keys as raw coefficients instead of ASN.1).
