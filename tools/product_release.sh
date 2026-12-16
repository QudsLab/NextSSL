#!/usr/bin/env bash
# GitHub releases of CommonSSL and TinySSL from the products-* artifacts in DIST (ci.yml products-release):
# one release <product>-v<version> per product with its 5 archives, its wheels and SHA256SUMS. An existing
# release is left alone (a version is published once).
set -euo pipefail
cd "$(dirname "$0")/.."
dist="$1"
ver=$(python3 tools/product_pkg.py version)
# one version for all three: no product release without NextSSL of the same version
gh release view "v$ver" > /dev/null || { echo "product_release: NextSSL v$ver is not released" >&2; exit 1; }
for p in tinyssl commonssl; do
  tag="${p}-v${ver}"
  if gh release view "$tag" > /dev/null 2>&1; then echo "$tag exists: left alone"; continue; fi
  files=$(ls "$dist/${p}-${ver}-"*.tar.gz "$dist/${p}-${ver}-"*.whl)
  n=$(ls "$dist/${p}-${ver}-"*.tar.gz | wc -l)
  if [ "$n" != 5 ]; then echo "product_release: $tag has $n archives, expected 5" >&2; exit 1; fi
  (cd "$dist" && sha256sum $(basename -a $files)) > "$dist/SHA256SUMS-$p"
  title=$( [ "$p" = tinyssl ] && echo TinySSL || echo CommonSSL )
  algos=$(tar -xzOf "$dist/${p}-${ver}-linux-x64.tar.gz" "${p}-${ver}-linux-x64/ALGORITHMS.txt" | wc -l)
  notes="$title $ver (beta): $algos algorithms, TLS 1.3 with post-quantum key exchange and signatures, built from
NextSSL commit $(git rev-parse HEAD). One archive per platform (library, C header, licenses); the Python wheels carry the
same library (pip install $p). Early development: not audited, not for production use."
  cp "$dist/SHA256SUMS-$p" "$dist/SHA256SUMS"
  gh release create "$tag" --latest=false --title "$title $ver beta" --notes "$notes" --target "$(git rev-parse HEAD)" \
    $files "$dist/SHA256SUMS"
  echo "published $tag"
done
