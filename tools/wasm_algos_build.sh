#!/usr/bin/env bash
# One shard of the per-algorithm wasm modules (CI release job wasm-algos, inside the test image):
#   bash tools/wasm_algos_build.sh K/N
# The same compilers, flags and target directory as the wasip1 tests of docker/test.sh (NEXTSSL_WASM), so the
# algorithm libraries of that build are reused and only the module crates of this shard compile and link.
# Output: $NEXTSSL_WASM_OUT/algos (modules, wasm-index.json of this shard, nextssl.js); tools/wasm_algos.py merge
# joins the shards. Kept out of docker/test.sh so a change here does not change any test layer's key.
set -euxo pipefail
cd "$(dirname "$0")/.."
PART="$1"
# the exact environment of docker/test.sh's wasm block (build scripts may key on any of these)
export CC_wasm32_unknown_unknown=clang AR_wasm32_unknown_unknown=llvm-ar
export CFLAGS_wasm32_unknown_unknown="--target=wasm32-wasip1 -isystem /usr/include/wasm32-wasi"
export CXX_wasm32_unknown_unknown=clang++
export CXXFLAGS_wasm32_unknown_unknown="--target=wasm32-wasip1 -isystem /usr/include/wasm32-wasi/c++/v1 -isystem /usr/include/wasm32-wasi"
export CC_wasm32_wasip1=clang AR_wasm32_wasip1=llvm-ar
export CFLAGS_wasm32_wasip1="-isystem /usr/include/wasm32-wasi"
export CXX_wasm32_wasip1=clang++
export CXXFLAGS_wasm32_wasip1="-isystem /usr/include/wasm32-wasi/c++/v1 -isystem /usr/include/wasm32-wasi"
export CARGO_TARGET_WASM32_WASIP1_RUSTFLAGS="-C link-arg=-zstack-size=67108864 -C link-arg=-L/usr/lib/wasm32-wasi"
WS=/tmp/wasm-algos
OUT="${NEXTSSL_WASM_OUT:-/tmp/wasm-out}/algos"
BIN="${CARGO_TARGET_DIR:-$PWD/target}/wasm32-wasip1/debug"
python3 tools/wasm_algos.py gen "$WS" --part "$PART"
cargo build --target wasm32-wasip1 --manifest-path "$WS/Cargo.toml" --workspace --keep-going
for f in "$BIN"/nsl_wasm_*.wasm; do
  if [ -f "$f" ]; then llvm-strip --strip-debug "$f"; fi
done
python3 tools/wasm_algos.py check "$WS" "$BIN" "$OUT" --part "$PART"
