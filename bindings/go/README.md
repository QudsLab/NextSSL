# NextSSL for Go

**NextSSL (Next Superset Security Library)**: an open, programmable archive of cryptographic algorithms,
post-quantum first, by QudsLab. https://github.com/QudsLab/NextSSL

```
go get github.com/QudsLab/NextSSL/bindings/go
```

```go
import nextssl "github.com/QudsLab/NextSSL/bindings/go"

h, _ := nextssl.Hash("sha3-256", []byte("abc"))
kp, _ := nextssl.Call("kem_keygen", "ml-kem-768", nil)            // [pk, sk]
enc, _ := nextssl.Call("kem_encaps", "ml-kem-768", nil, kp[0])    // [ct, ss]
```

No cgo (Go 1.22+; on macOS 15+ Go 1.24+, whose linker writes the LC_UUID that dyld requires). On first use the package downloads the native library of the same release for your platform (Linux
x64/arm64, Windows x64/arm64, macOS arm64) from the GitHub release, checks it against the release's
SHA256SUMS and caches it (`os.UserCacheDir()/nextssl`, override with `NEXTSSL_CACHE`). `NEXTSSL_LIBRARY` points
to a library of your own. `nextssl.Load(true)` loads the library that also holds the GPL/LGPL algorithms.

> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.
