# TinySSL for Go

TinySSL (Tiny Super Secure Layer): small post-quantum TLS 1.3 and crypto library, part of [NextSSL](https://github.com/QudsLab/NextSSL).

```
go get github.com/QudsLab/NextSSL/tinyssl@v0.0.3
```

```go
import "github.com/QudsLab/NextSSL/tinyssl"

digest, err := tinyssl.Hash("sha3-512", []byte("abc"))
kp, err := tinyssl.Call("kem_keygen", "ml-kem-1024", nil)          // [pk, sk]
enc, err := tinyssl.Call("kem_encaps", "ml-kem-1024", nil, kp[0])  // [ct, ss]
```

No cgo (Go 1.22+; on macOS 15+ Go 1.24+). Linux x64/arm64 (glibc 2.34 or newer, e.g. Ubuntu 22.04, Debian 12), Windows x64/arm64, macOS arm64. The native
library is inside the module, byte-identical to the one in the GitHub release `tinyssl-v0.0.3`; a program embeds only the
library of its own platform and writes it to `tinyssl.CacheDir()` at the first start (`TINYSSL_CACHE` moves it).
`TINYSSL_LIBRARY` points to one of your own. Every C function `nextssl_<name>` of the
[C ABI](https://github.com/QudsLab/NextSSL/blob/main/docs/bindings/c-abi.md) is `tinyssl.Call("<name>", ...)`.

> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.
