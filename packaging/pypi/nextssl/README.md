# NextSSL for Python

**NextSSL (Next Superset Security Library)**: an open, programmable archive of cryptographic algorithms,
post-quantum first, by QudsLab. Source, documentation and every release: https://github.com/QudsLab/NextSSL

```
pip install nextssl
```

```python
import nextssl

nextssl.hash('sha3-256', b'abc')
pk, sk = nextssl.call('kem_keygen', 'ml-kem-768', None)
ct, ss = nextssl.call('kem_encaps', 'ml-kem-768', None, pk)
assert nextssl.call('kem_decaps', 'ml-kem-768', None, sk, ct)[0] == ss
print(len(nextssl.algorithms()), 'algorithms')
```

The wheel is small and pure Python. On first use it downloads the native library of the same release for your
platform (Linux x64/arm64, Windows x64/arm64, macOS arm64) from the GitHub release, checks its SHA-256 against
the value built into the package, and caches it (`~/.cache/nextssl`, `%LOCALAPPDATA%\nextssl`,
`~/Library/Caches/nextssl`; override with `NEXTSSL_CACHE`). Set `NEXTSSL_LIBRARY` to use a library you built
yourself. `copyleft=True` loads the second library that also holds the GPL/LGPL algorithms.

Every C function is reachable through `nextssl.call('<name>', ...)`: strings for `const char*` (None for no
parameters), bytes for inputs, ints for scalars; outputs come back as a tuple. Legacy, broken, research and
unverified algorithms are only reachable through the `root_*` functions.

> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.
