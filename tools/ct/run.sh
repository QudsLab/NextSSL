#!/usr/bin/env bash
# Constant-time check of the CommonSSL and TinySSL libraries built by tools/product_build.py (Linux x86_64):
# compiles tools/ct/ct_check.c against each product and runs it under Valgrind memcheck with the secrets
# poisoned (see the comment at the top of ct_check.c). Writes ct-<product>.log next to the dist directory.
#
#   bash tools/ct/run.sh [DIST]      DIST defaults to target/products/dist
#
# Exit status: 0 when no product has a finding beyond the documented ones (docs/CONSTANT_TIME.md), 1 otherwise.
set -euo pipefail
DIST=${1:-target/products/dist}
here=$(cd "$(dirname "$0")" && pwd)
status=0
for p in tinyssl commonssl; do
  d=$(ls -d "$DIST/$p"/linux-x64* 2>/dev/null | head -1 || true)
  if [ -z "$d" ]; then echo "ct: no $p build under $DIST"; status=1; continue; fi
  cc -O1 -g -o "ct_check_$p" "$here/ct_check.c" -I"$d/include" -L"$d/lib" -l"$p" -Wl,-rpath,"$d/lib"
  log="ct-$p.log"
  # --error-exitcode makes memcheck findings visible in the status; the log keeps every report with its origin.
  if valgrind --error-exitcode=99 --track-origins=yes --num-callers=30 "./ct_check_$p" "$p" >"$log" 2>&1; then
    echo "ct: $p clean"
  else
    rc=$?
    python3 "$here/summary.py" "$log" "$p" || status=1
    [ "$rc" = 99 ] || { echo "ct: $p harness failed (exit $rc)"; status=1; }
  fi
done
exit $status
