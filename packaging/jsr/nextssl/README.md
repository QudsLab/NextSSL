# NextSSL for JavaScript / TypeScript

```
npm install nextssl          # or: deno add jsr:@qudslab/nextssl
```

**NextSSL (Next Superset Security Library)**: an open, programmable archive of cryptographic algorithms,
post-quantum first, by QudsLab. Works in browsers, Node 18+, Deno, Bun and Next.js.
Source and releases: https://github.com/QudsLab/NextSSL

Every algorithm is its own small WebAssembly module. The modules are in the GitHub release archive
`nextssl-<version>-wasm-algos.tar.gz`; serve them with your app (for Next.js: `public/nextssl/`) and load only
the ones you need. Each module is checked against the SHA-256 in this package's index before it runs.

```js
import { loadAlgorithm } from 'nextssl';   // Deno: 'jsr:@qudslab/nextssl'

const kem = await loadAlgorithm('ml-kem-768', '/nextssl/');
const [pk, sk] = kem.call('root_kem_keygen', 'ml-kem-768', null);
const [ct, ss] = kem.call('root_kem_encaps', 'ml-kem-768', null, pk);
const [ss2] = kem.call('root_kem_decaps', 'ml-kem-768', null, sk, ct);
```

`call(name, ...)` reaches every function of the C ABI (`nextssl_<name>`; see USAGE.md in the archive).

> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.
