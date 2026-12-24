#!/usr/bin/env bash
# NextSSL test runner (Docker image docker/Dockerfile.test, same image in CI).
#
# Always runs the base suite (gen --check, fmt, clippy, test) unless NEXTSSL_SKIP_BASE=1.
# Slow layers are opt-in through env flags:
#   NEXTSSL_SYMBOLS=1     cargo xtask check-symbols (nm over the ffi staticlib/cdylib + C archives)
#   NEXTSSL_MIRI=1        cargo +nightly miri test (core, registry and ffi unit tests; see scope note below)
#   NEXTSSL_FUZZ_SECS=N   run every fuzz target for N seconds (libFuzzer, ASan)
#   NEXTSSL_FUZZ_BUILD=1  only build the fuzz targets
#   NEXTSSL_ASAN=1        nightly -Zsanitizer=address + C compiled with ASan/UBSan, -Zbuild-std
#   NEXTSSL_WASM=1        wasm32-unknown-unknown build + wasm32-wasip1 tests under wasmtime
#   NEXTSSL_WASM_BUILD=1  the same builds (incl. wasip1 test binaries), nothing run (CI build stage)
#   NEXTSSL_FFI_SWEEP=1   one round trip per registered algorithm through the C ABI (native, about 4 minutes)
#   NEXTSSL_WASM_ALGOS=1  with NEXTSSL_WASM or NEXTSSL_WASM_BUILD: one wasm32-wasip1 module per registered algorithm
#                         (tools/wasm_algos.py), each selftested in wasmtime; with NEXTSSL_WASM_OUT they go to
#                         $NEXTSSL_WASM_OUT/algos with wasm-index.json and the JS loader nextssl.js
#   NEXTSSL_ALL=1         all of the above (fuzz seconds default 60)
set -euxo pipefail
cd "$(dirname "$0")/.."
# Test reports (tools/testrun.py) go here; CI mounts a host directory and uploads it.
REPORT_DIR="${NEXTSSL_REPORT_DIR:-/tmp/test-report}"
# Options shared by every tools/testrun.py call: NEXTSSL_SHARD=K/N runs one shard (CI splits a
# platform over several jobs); the registry's copyleft and heavy algorithms are always included, so
# their KATs run too.
TESTRUN_OPTS="--umbrella-features nextssl-registry/copyleft,nextssl-registry/all-heavy"
if [ -n "${NEXTSSL_SHARD:-}" ]; then TESTRUN_OPTS="$TESTRUN_OPTS --shard $NEXTSSL_SHARD"; fi
# TESTRUN_DEADLINE=SECONDS: testrun stops building and starting tests after this time, so a CI job saves
# its caches before the job limit (not NEXTSSL_*: it does not change a result, so it is not keyed).
if [ -n "${TESTRUN_DEADLINE:-}" ]; then TESTRUN_OPTS="$TESTRUN_OPTS --deadline $TESTRUN_DEADLINE"; fi
# NEXTSSL_RESULT_CACHE=DIR: crates whose inputs passed before are not built or run again (see
# tools/testrun.py); NEXTSSL_RESULT_CACHE_WRITE_ONLY=1 runs everything and only records the passes.
if [ -n "${NEXTSSL_RESULT_CACHE:-}" ]; then
  TESTRUN_OPTS="$TESTRUN_OPTS --result-cache $NEXTSSL_RESULT_CACHE"
  if [ "${NEXTSSL_RESULT_CACHE_WRITE_ONLY:-0}" = "1" ]; then TESTRUN_OPTS="$TESTRUN_OPTS --result-cache-write-only"; fi
fi

if [ "${NEXTSSL_ALL:-0}" = "1" ]; then
  export NEXTSSL_SYMBOLS=1 NEXTSSL_MIRI=1 NEXTSSL_ASAN=1 NEXTSSL_WASM=1
  export NEXTSSL_FUZZ_SECS="${NEXTSSL_FUZZ_SECS:-60}"
fi

if [ "${NEXTSSL_SKIP_BASE:-0}" != "1" ]; then
  cargo xtask gen --check
  cargo fmt --all --check
  cargo clippy --workspace --all-targets -- -D warnings
  # Every test in its own process, in parallel, with a time limit; nothing stops the run (tools/testrun.py).
  # The registry smoke walks the whole catalog in one test: 4 algorithms at a time, longer limit.
  SMOKE_JOBS=4 python3 tools/testrun.py --out "$REPORT_DIR/base" $TESTRUN_OPTS --crate-timeout nextssl-registry=1800 -- --workspace
fi

if [ "${NEXTSSL_FFI_SWEEP:-0}" = "1" ]; then
  # Registry-driven: every algorithm through the generic nextssl_root_* functions (crates/nextssl-ffi/src/abi_sweep.rs).
  NEXTSSL_FFI_SWEEP=1 cargo test -p nextssl-ffi sweep -- --nocapture
fi

# Layers without per-crate result caching are skipped when their inputs are bit for bit those of an
# earlier passing run (tools/layer_cache.py, records in $NEXTSSL_RESULT_CACHE; never skipped locally).
LAYER_CACHE="python3 tools/layer_cache.py"

if [ "${NEXTSSL_SYMBOLS:-0}" = "1" ] && ! $LAYER_CACHE check symbols; then
  cargo xtask check-symbols
  $LAYER_CACHE record symbols
fi

if [ "${NEXTSSL_MIRI:-0}" = "1" ] && ! $LAYER_CACHE check miri; then
  # KAT tests read algos/**/kat/*.json, so Miri needs host file access.
  # blake2b (C via FFI) is skipped under cfg(miri); the ffi crate is exercised with pure-Rust algos.
  MIRIFLAGS="-Zmiri-disable-isolation" CARGO_TARGET_DIR=/tmp/target-miri \
    cargo +nightly miri test -p nextssl-core -p nextssl-registry -p nextssl-ffi --lib
  # Scope: library unit tests only. Excluded: crates/nextssl-registry/tests/kat.rs, which runs every
  # algorithm of the catalog (388) and the published KATs; under the Miri interpreter that does not
  # finish in CI time (SLH-DSA, ML-DSA, scrypt, ...). The same file runs natively, under ASan/UBSan
  # and in wasmtime. Individual pure-Rust algorithm crates are not run under Miri.
  $LAYER_CACHE record miri
fi

if [ "${NEXTSSL_ASAN:-0}" = "1" ]; then
  # Rust under AddressSanitizer; the C upstreams are built with ASan+UBSan by their build.rs.
  # rustc supplies the ASan runtime, which also carries the UBSan handlers. UBSan reports (file:line and
  # the check) instead of trapping with a bare SIGILL: CC is tools/clang-ubsan-report, which drops the
  # build scripts' -fsanitize-trap=undefined and lets the C code recover from every report. The test
  # runs on (halt_on_error=0), so one CI run lists every UB and memory error; testrun.py fails each
  # test that printed a report. handle_sigill symbolizes any trap that is left.
  # Each test runs in its own process (tools/testrun.py), so a sanitizer abort fails only that test.
  NEXTSSL_C_SANITIZE=1 \
  CC="$PWD/tools/clang-ubsan-report" \
  CXX="$PWD/tools/clang++-ubsan-novptr" \
  RUSTFLAGS="-Zsanitizer=address" \
  ASAN_OPTIONS="detect_leaks=1:abort_on_error=0:halt_on_error=0:handle_sigill=1:symbolize=1" \
  UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=0" \
  ASAN_SYMBOLIZER_PATH="$(ls /usr/lib/llvm-*/bin/llvm-symbolizer 2>/dev/null | head -1)" \
  CARGO_TARGET_DIR=/tmp/target-asan \
  SMOKE_JOBS=4 \
    python3 tools/testrun.py --out "$REPORT_DIR/asan" $TESTRUN_OPTS --cargo "cargo +nightly" --timeout 1200 --max-per-algo 50 \
    --crate-timeout nextssl-registry=3600 -- -Zbuild-std --target x86_64-unknown-linux-gnu --workspace
fi

FUZZ_TARGETS=$(cd fuzz/fuzz_targets && ls *.rs | sed 's/\.rs$//')
# fuzz-smoke on unchanged inputs is skipped like the other layers: 30 s per target finds little that
# the same 30 s did not find on the same code.
FUZZ_LAYER="fuzz ${NEXTSSL_FUZZ_BUILD:-0} ${NEXTSSL_FUZZ_SECS:-}"
if { [ "${NEXTSSL_FUZZ_BUILD:-0}" = "1" ] || [ -n "${NEXTSSL_FUZZ_SECS:-}" ]; } && $LAYER_CACHE check $FUZZ_LAYER; then
  NEXTSSL_FUZZ_BUILD=0
  NEXTSSL_FUZZ_SECS=
fi
if [ "${NEXTSSL_FUZZ_BUILD:-0}" = "1" ] || [ -n "${NEXTSSL_FUZZ_SECS:-}" ]; then
  FUZZ_RAN=1
  # The fuzz targets reach a small part of the algorithms (fuzz/algos.txt); linking the whole catalog in
  # release made the build 2-5 h (run 47733652654: cancelled at 350 min). The generated tables are
  # cut to that list for the build only and written back in full afterwards, also on failure.
  cargo xtask gen --only fuzz/algos.txt
  FUZZ_RC=0
  (cd fuzz && cargo +nightly fuzz build) || FUZZ_RC=$?
  cargo xtask gen > /dev/null
  [ "$FUZZ_RC" = 0 ] || exit "$FUZZ_RC"
fi
if [ -n "${NEXTSSL_FUZZ_SECS:-}" ]; then
  mkdir -p /tmp/fuzzlogs
  # Run the binaries `cargo fuzz build` made, directly: `cargo fuzz run` would build again for every
  # target (run 45202466359: 8 rebuilds of 12 min for 4 x 30 s of fuzzing).
  FUZZ_BIN="${CARGO_TARGET_DIR:-fuzz/target}/x86_64-unknown-linux-gnu/release"
  for t in $FUZZ_TARGETS; do
    mkdir -p "fuzz/corpus/$t" "fuzz/artifacts/$t"
    # A crash makes libFuzzer exit non-zero, which fails the script (pipefail). ASAN_OPTIONS is what
    # `cargo fuzz run` sets: identical constants of different upstreams are reported as ODR
    # violations otherwise (hawk512 bits_lim00/bits_lims1, run 45377985234).
    ASAN_OPTIONS="detect_odr_violation=0" "$FUZZ_BIN/$t" -artifact_prefix="fuzz/artifacts/$t/" -max_total_time="$NEXTSSL_FUZZ_SECS" \
      -print_final_stats=1 "fuzz/corpus/$t" 2>&1 | tee "/tmp/fuzzlogs/$t.log"
  done
  set +x
  for t in $FUZZ_TARGETS; do
    echo "FUZZ $t: $(grep -h 'stat::number_of_executed_units' "/tmp/fuzzlogs/$t.log" | tail -1)"
  done
  set -x
fi
if [ "${FUZZ_RAN:-0}" = "1" ]; then $LAYER_CACHE record $FUZZ_LAYER; fi

if [ "${NEXTSSL_WASM:-0}" = "1" ] || [ "${NEXTSSL_WASM_BUILD:-0}" = "1" ]; then
  # NEXTSSL_WASM_BUILD=1 (CI build stage): build everything for both wasm targets, run nothing.
  # NEXTSSL_WASM=1 (CI test stage): the same, then the tests in wasmtime.
  # The C upstreams are compiled with clang for wasm, against the Debian wasi-libc headers.
  # The wasi headers refuse the bare unknown-unknown target, so the C objects are compiled with
  # --target=wasm32-wasip1.
  export CC_wasm32_unknown_unknown=clang AR_wasm32_unknown_unknown=llvm-ar
  export CFLAGS_wasm32_unknown_unknown="--target=wasm32-wasip1 -isystem /usr/include/wasm32-wasi"
  export CC_wasm32_wasip1=clang AR_wasm32_wasip1=llvm-ar
  export CFLAGS_wasm32_wasip1="-isystem /usr/include/wasm32-wasi"
  # C++ upstreams (Crypto++, PHC entries) use the Debian wasi libc++ (libc++-dev-wasm32); the C++
  # headers must come before the C ones. Each C++ build.rs links static c++ and c++abi on wasm32.
  export CXX_wasm32_unknown_unknown=clang++ CXX_wasm32_wasip1=clang++
  export CXXFLAGS_wasm32_unknown_unknown="--target=wasm32-wasip1 -isystem /usr/include/wasm32-wasi/c++/v1 -isystem /usr/include/wasm32-wasi"
  export CXXFLAGS_wasm32_wasip1="-isystem /usr/include/wasm32-wasi/c++/v1 -isystem /usr/include/wasm32-wasi"
  # Many C upstreams call malloc/calloc/free/assert/errno, and wasm32-unknown-unknown has no libc, so the
  # Debian wasi-libc archive is linked in. The module then carries WASI imports: this step is a link
  # check of the whole catalog, not a ready-to-ship browser module. getrandom 0.4 needs its wasm_js
  # backend cfg (see crates/nextssl-wasm/Cargo.toml); this env var replaces .cargo/config.toml rustflags.
  # Both wasm builds always run (--keep-going, failures collected) so one pass reports every crate.
  WASM_FAIL=0
  # The browser module is built once: by the last shard when the tests are split (NEXTSSL_SHARD=N/N),
  # because shard 1 already builds every algorithm library and is the longest (run 45679985523: the
  # time outside build and tests, mostly this module, was 1128 s of wasm 1/2 and 148 s of wasm 2/2).
  case "${NEXTSSL_SHARD:-1/1}" in
    1/1|2/2|3/3|4/4|5/5|6/6|7/7|8/8|9/9)
      # On unchanged inputs (tools/layer_cache.py) the module of the earlier passing build is reused:
      # it is kept next to the record, so the release still gets the module of exactly these inputs.
      MODULE="${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/nextssl_wasm.wasm"
      KEPT="${NEXTSSL_RESULT_CACHE:-/nonexistent}/layers/nextssl_wasm.wasm"
      if [ -f "$KEPT" ] && $LAYER_CACHE check wasm-browser; then
        MODULE="$KEPT"
      else
        # C++ upstreams link the wasi libc++ (as on wasm32-wasip1); the shared build.rs helper would pick
        # stdc++ for target os "unknown", which does not exist for wasm.
        CXXSTDLIB=c++ \
        CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS='--cfg getrandom_backend="wasm_js" -C link-arg=-L/usr/lib/wasm32-wasi -C link-arg=-lc' \
          cargo build -p nextssl-wasm --target wasm32-unknown-unknown --release --locked --keep-going || WASM_FAIL=1
        ls -l "$MODULE" || WASM_FAIL=1
        if [ "$WASM_FAIL" = "0" ] && [ -n "${NEXTSSL_RESULT_CACHE:-}" ]; then
          mkdir -p "$NEXTSSL_RESULT_CACHE/layers"
          cp "$MODULE" "$KEPT"
          $LAYER_CACHE record wasm-browser
        fi
      fi
      # NEXTSSL_WASM_OUT: CI copies the module out; the wasm pre-release job publishes this exact file
      # instead of building it again.
      if [ -n "${NEXTSSL_WASM_OUT:-}" ] && [ "$WASM_FAIL" = "0" ]; then
        cp "$MODULE" "$NEXTSSL_WASM_OUT/" || WASM_FAIL=1
      fi
      ;;
  esac
  # KAT + unit tests inside wasmtime (/src preopened so the KAT json files are readable).
  # The default 1 MiB wasm stack overflows in the larger code-based schemes (CROSS, McEliece).
  # NEXTSSL_WASM=1: every test in its own wasmtime process, in parallel, killed after
  # NEXTSSL_WASM_TEST_SECS (tools/testrun.py). NEXTSSL_WASM_BUILD=1: the same test binaries, not run.
  # No comment lines inside the continued commands below: a comment ends the command there (run 45182945205).
  export CARGO_TARGET_WASM32_WASIP1_RUSTFLAGS="-C link-arg=-zstack-size=67108864 -C link-arg=-L/usr/lib/wasm32-wasi"
  if [ "${NEXTSSL_WASM:-0}" = "1" ]; then
    python3 tools/testrun.py --out "$REPORT_DIR/wasm" $TESTRUN_OPTS --runner "wasmtime run --dir=/src" \
      --timeout "${NEXTSSL_WASM_TEST_SECS:-1200}" --crate-timeout nextssl-registry=3600 \
      -- --target wasm32-wasip1 --workspace --exclude xtask --exclude nextssl-wasm \
      || WASM_FAIL=1
  else
    cargo build --tests --target wasm32-wasip1 --workspace --exclude xtask --exclude nextssl-wasm --keep-going \
      --message-format=json-render-diagnostics > /tmp/wasm-artifacts.json \
      || WASM_FAIL=1
    # The test modules must also be valid wasm (a C declaration/definition mismatch links natively but not on
    # wasm); the test stage finds that only when it lists the tests under wasmtime (tools/wasm_validate.py).
    python3 tools/wasm_validate.py /tmp/wasm-artifacts.json || WASM_FAIL=1
  fi
  # Per-algorithm modules (release runs): built with the same flags and target directory as the wasip1
  # tests above, so every algorithm library is reused and only the small module crates compile and link.
  # The modules carry no debug info (llvm-strip), and every one must pass its selftest (wasm_algos.py check).
  if [ "${NEXTSSL_WASM_ALGOS:-0}" = "1" ]; then
    ALGOS_WS=/tmp/wasm-algos
    ALGOS_OUT="${NEXTSSL_WASM_OUT:-/tmp/wasm-out}/algos"
    python3 tools/wasm_algos.py gen "$ALGOS_WS" || WASM_FAIL=1
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"       cargo build --target wasm32-wasip1 --manifest-path "$ALGOS_WS/Cargo.toml" --workspace --keep-going || WASM_FAIL=1
    ALGOS_BIN="${CARGO_TARGET_DIR:-$PWD/target}/wasm32-wasip1/debug"
    for f in "$ALGOS_BIN"/nsl_wasm_*.wasm; do
      if [ -f "$f" ]; then llvm-strip --strip-debug "$f" || WASM_FAIL=1; fi
    done
    python3 tools/wasm_algos.py check "$ALGOS_WS" "$ALGOS_BIN" "$ALGOS_OUT" || WASM_FAIL=1
  fi
  if [ "$WASM_FAIL" != "0" ]; then echo "wasm: FAILED"; exit 1; fi
fi
