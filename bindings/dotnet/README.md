# NextSSL for .NET

**NextSSL (Next Superset Security Library)**: an open, programmable archive of cryptographic algorithms,
post-quantum first, by QudsLab. https://github.com/QudsLab/NextSSL

```
dotnet add package NextSSL
```

```csharp
using QudsLab.NextSSL;

byte[] digest = Nextssl.Hash("sha3-256", "abc"u8.ToArray());
var kp = Nextssl.Call("kem_keygen", "ml-kem-768", null);           // [pk, sk]
var enc = Nextssl.Call("kem_encaps", "ml-kem-768", null, kp[0]);   // [ct, ss]
```

.NET 8+. On first use the package downloads the native library of the same release for your platform (Linux
x64/arm64, Windows x64/arm64, macOS arm64) from the GitHub release, checks it against the release's
SHA256SUMS and caches it (override with `NEXTSSL_CACHE`; `NEXTSSL_LIBRARY` points to a library of your own).
`Nextssl.Load(true)` loads the library that also holds the GPL/LGPL algorithms.

> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.
