# NextSSL for PHP

**NextSSL (Next Superset Security Library)**: an open, programmable archive of cryptographic algorithms,
post-quantum first, by QudsLab. https://github.com/QudsLab/NextSSL

```
composer require qudslab/nextssl
```

Needs PHP 8.1+ with the FFI extension (`ffi.enable=1` for web requests, or `preload`).

```php
use QudsLab\NextSSL\NextSSL;

$digest = NextSSL::hash('sha3-256', 'abc');
[$pk, $sk] = NextSSL::call('kem_keygen', 'ml-kem-768', null);
[$ct, $ss] = NextSSL::call('kem_encaps', 'ml-kem-768', null, $pk);
```

On first use the package downloads the native library of the same release for your platform from the GitHub
release, checks it against the release's SHA256SUMS and caches it (override with `NEXTSSL_CACHE`;
`NEXTSSL_LIBRARY` points to a library of your own). `NextSSL::callCopyleft()` uses the library that also holds
the GPL/LGPL algorithms.

> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.
