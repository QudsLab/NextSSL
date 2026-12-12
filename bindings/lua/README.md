# NextSSL for Lua

**NextSSL (Next Superset Security Library)**: an open, programmable archive of cryptographic algorithms,
post-quantum first, by QudsLab. https://github.com/QudsLab/NextSSL

```
luarocks install nextssl
```

Needs LuaJIT (its FFI), or another Lua with the `cffi-lua` rock, and `curl` and `tar` for the first use.
Run `luarocks` itself with a standard Lua (`luarocks --lua-version=5.1 install nextssl`): under LuaJIT it cannot read the
index of luarocks.org, which is too large for LuaJIT, whatever the package.

```lua
local nextssl = require "nextssl"

local digest = nextssl.hash("sha3-256", "abc")
local pk, sk = nextssl.call("kem_keygen", "ml-kem-768", nil)
local ct, ss = nextssl.call("kem_encaps", "ml-kem-768", nil, pk)
```

Every C function `nextssl_<name>` of the [C ABI](https://github.com/QudsLab/NextSSL/blob/main/docs/USAGE.md) is
reachable by its name: text or null for `const char *`, bytes for inputs, integers for scalars; the outputs come
back in order. An error code of the library is raised as an error.

On first use the package downloads the native library of the same release for your platform from the GitHub
release, checks it against the release's SHA256SUMS and caches it (override with `NEXTSSL_CACHE`;
`NEXTSSL_LIBRARY` points to a library of your own). Platforms: Linux x64/arm64, Windows x64/arm64, macOS arm64.
`nextssl.call_copyleft` uses the library that also holds the GPL/LGPL algorithms.

> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may change.
