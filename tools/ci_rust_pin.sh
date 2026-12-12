#!/usr/bin/env bash
# Keep the `stable` toolchain of a CI runner at one exact version (platform.yml):
#   bash tools/ci_rust_pin.sh 1.100.1
# Every result key holds `rustc -vV`, and cargo's fingerprints hold the toolchain's path, so a runner that gets
# a newer stable finds no cached result and no usable build directory. When `stable` is another version, the
# named one is installed and moved to stable's place; otherwise this does nothing.
set -euo pipefail
want="$1"
have=$(rustc +stable --version | cut -d' ' -f2)
if [ "$have" != "$want" ]; then
  echo "stable is $have, the caches were made with $want: installing $want in its place"
  rustup toolchain install "$want" --profile minimal --component clippy --component rustfmt --no-self-update
  host=$(rustc +stable -vV | sed -n 's/^host: //p')
  dir="$(rustup show home)/toolchains"
  rm -rf "$dir/stable-$host"
  mv "$dir/$want-$host" "$dir/stable-$host"
  have=$(rustc +stable --version | cut -d' ' -f2)
fi
[ "$have" = "$want" ] || { echo "stable is $have, expected $want" >&2; exit 1; }
cargo +stable --version
cargo +stable clippy --version
