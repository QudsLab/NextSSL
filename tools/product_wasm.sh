#!/usr/bin/env bash
# CommonSSL and TinySSL as one WebAssembly module each, for the npm and JSR packages (tools/product_lang.py).
#   bash tools/product_wasm.sh OUT     inside the test image (docker/Dockerfile.test); writes OUT/<product>.wasm
# The whole product profile is in the module, TLS 1.3 included: it does no I/O, the JavaScript side owns the socket.
# The compilers and flags are those of the wasip1 tests (docker/test.sh) and of the per-algorithm modules.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$1"
export CC_wasm32_wasip1=clang AR_wasm32_wasip1=llvm-ar
export CFLAGS_wasm32_wasip1="-isystem /usr/include/wasm32-wasi"
export CXX_wasm32_wasip1=clang++
export CXXFLAGS_wasm32_wasip1="-isystem /usr/include/wasm32-wasi/c++/v1 -isystem /usr/include/wasm32-wasi"
# 8 MiB of stack: ML-DSA-87 and SLH-DSA need more than the 1 MiB default; the per-algorithm modules have 64 MiB for
# the large research schemes, which no product holds.
export CARGO_TARGET_WASM32_WASIP1_RUSTFLAGS="-C link-arg=-zstack-size=8388608 -C link-arg=-L/usr/lib/wasm32-wasi"
mkdir -p "$OUT"
for p in tinyssl commonssl; do
  python3 tools/product_build.py "$p" --target wasm32-wasip1
  cp "target/products/dist/$p/wasm32-wasip1/lib/$p.wasm" "$OUT/$p.wasm"
done
ls -l "$OUT"
