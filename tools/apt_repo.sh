#!/usr/bin/env bash
# Debian/Ubuntu packages of a release and a signed flat apt repository, as files of the GitHub release
# (ci.yml, job publish-apt). Users point apt at https://github.com/QudsLab/NextSSL/releases/latest/download ./
# so `apt upgrade` always follows the newest release.
#
#   nextssl           the library (libnextssl_ffi.so), nextssl.h, the licenses; every algorithm that is not GPL/LGPL
#   nextssl-copyleft  the same with the GPL/LGPL algorithms; replaces nextssl
#   commonssl         CommonSSL (libcommonssl.so, /usr/include/commonssl/nextssl.h), from the release commonssl-v<version>
#   tinyssl           TinySSL (libtinyssl.so, /usr/include/tinyssl/nextssl.h), from the release tinyssl-v<version>
#                     The products keep their header in their own directory, so all three can be installed together:
#                     cc app.c -I/usr/include/commonssl -lcommonssl
#
# Usage: bash tools/apt_repo.sh <version> <out dir>
# Needs: gh (GH_TOKEN), dpkg-deb, apt-ftparchive, gpg with exactly one secret key (GNUPGHOME).
set -euo pipefail
ver="$1"
out="$2"
repo=QudsLab/NextSSL
work="${RUNNER_TEMP:-/tmp}/apt-work"
rm -rf "$work"
mkdir -p "$work" "$out"
out=$(cd "$out" && pwd)

# Debian package of a shared object's NEEDED entry. An entry that is not here stops the build: a missing Depends
# would install a library that cannot load.
dep_of() {
  case "$1" in
    libc.so.6 | libm.so.6 | libdl.so.2 | libpthread.so.0 | librt.so.1 | ld-linux-*.so.*) echo libc6 ;;
    libgcc_s.so.1) echo libgcc-s1 ;;
    libstdc++.so.6) echo libstdc++6 ;;
    *) echo "apt_repo: no Debian package known for $1" >&2; return 1 ;;
  esac
}

# " (>= version)" of libstdc++6 for the newest GLIBCXX symbol version a library uses (Debian's libstdc++6 symbols file).
# Without it apt would install the package on a system whose libstdc++ cannot load it.
cxx_of() { # <shared object>
  local v
  v=$(objdump -T "$1" | grep -o 'GLIBCXX_[0-9.]*' | sed 's/GLIBCXX_//' | sort -uV | tail -1)
  case "$v" in
    '' | 3.4 | 3.4.? | 3.4.1? | 3.4.2?) ;; # GCC 11 or older: older than the glibc that is required anyway
    3.4.30) echo ' (>= 12)' ;;
    3.4.31) echo ' (>= 13.1)' ;;
    3.4.32) echo ' (>= 13.2)' ;;
    3.4.33) echo ' (>= 14)' ;;
    *) echo "apt_repo: no Debian version known for GLIBCXX_$v" >&2; return 1 ;;
  esac
}

build() { # <platform> <debian arch> <multiarch triplet> <variant: main|copyleft>
  local platform=$1 arch=$2 triplet=$3 variant=$4
  local suffix='' pkg=nextssl
  if [ "$variant" = copyleft ]; then suffix=-copyleft; pkg=nextssl-copyleft; fi
  local name="nextssl-$ver-$platform$suffix"
  local src="$work/src" root="$work/root"
  rm -rf "$src" "$root"
  mkdir -p "$src"
  gh release download "v$ver" --repo "$repo" --pattern "$name.tar.gz" --dir "$work"
  tar -C "$src" -xzf "$work/$name.tar.gz"
  rm "$work/$name.tar.gz"
  local dir="$src/$name"
  [ -f "$dir/lib/libnextssl_ffi.so" ] || { echo "apt_repo: $name has no lib/libnextssl_ffi.so" >&2; return 1; }

  mkdir -p "$root/DEBIAN" "$root/usr/lib/$triplet" "$root/usr/include" "$root/usr/share/doc/$pkg"
  install -m 0644 "$dir/lib/libnextssl_ffi.so" "$root/usr/lib/$triplet/"
  install -m 0644 "$dir/include/"*.h "$root/usr/include/"
  install -m 0644 "$dir/LICENSE" "$root/usr/share/doc/$pkg/copyright"
  install -m 0644 "$dir/USAGE.md" "$dir/BUILD_INFO.txt" "$root/usr/share/doc/$pkg/"
  cp -R "$dir/licenses" "$root/usr/share/doc/$pkg/licenses"
  chmod -R u=rwX,go=rX "$root/usr"

  # Depends from the library itself: its NEEDED entries and the newest glibc symbol version it uses
  local deps=() so glibc cxx
  for so in $(readelf -d "$root/usr/lib/$triplet/libnextssl_ffi.so" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
    deps+=("$(dep_of "$so")")
  done
  cxx=$(cxx_of "$root/usr/lib/$triplet/libnextssl_ffi.so")
  glibc=$(objdump -T "$root/usr/lib/$triplet/libnextssl_ffi.so" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)
  local depends
  depends=$(printf '%s\n' "${deps[@]}" | sort -u | sed -e "s/^libc6\$/libc6 (>= $glibc)/" -e "s/^libstdc++6\$/libstdc++6$cxx/" | paste -sd, - | sed 's/,/, /g')

  {
    echo "Package: $pkg"
    echo "Version: $ver"
    echo "Architecture: $arch"
    echo "Section: libs"
    echo "Priority: optional"
    echo "Maintainer: QudsLab <qudslab@users.noreply.github.com>"
    echo "Installed-Size: $(du -sk "$root/usr" | cut -f1)"
    echo "Depends: $depends"
    if [ "$variant" = copyleft ]; then
      echo "Provides: nextssl (= $ver)"
      echo "Conflicts: nextssl"
      echo "Replaces: nextssl"
    fi
    echo "Homepage: https://github.com/$repo"
    if [ "$variant" = copyleft ]; then
      echo "Description: NextSSL cryptographic algorithm library, with the GPL/LGPL algorithms"
    else
      echo "Description: NextSSL cryptographic algorithm library"
    fi
    echo " NextSSL (Next Superset Security Library): open archive of cryptographic algorithms,"
    echo " post-quantum first, as one C library (libnextssl_ffi.so) with the header nextssl.h."
    echo " Early development, not audited. The licenses of every algorithm are in"
    echo " /usr/share/doc/$pkg/licenses."
  } > "$root/DEBIAN/control"

  dpkg-deb --root-owner-group -Zxz --build "$root" "$out/${pkg}_${ver}_${arch}.deb"
  rm -rf "$src" "$root"
}

# CommonSSL and TinySSL: the library of the product's release archive (owner rule: the package carries its library).
build_product() { # <product> <platform> <debian arch> <multiarch triplet>
  local pkg=$1 platform=$2 arch=$3 triplet=$4
  local title
  case "$pkg" in
    commonssl) title="CommonSSL (Common Standard Security Library): the standard post-quantum algorithms and TLS 1.3" ;;
    tinyssl) title="TinySSL (Tiny Super Secure Layer): the smallest, strict post-quantum set and TLS 1.3" ;;
    *) echo "apt_repo: unknown product $pkg" >&2; return 1 ;;
  esac
  local name="$pkg-$ver-$platform"
  local src="$work/src" root="$work/root"
  rm -rf "$src" "$root"
  mkdir -p "$src"
  gh release download "$pkg-v$ver" --repo "$repo" --pattern "$name.tar.gz" --dir "$work"
  tar -C "$src" -xzf "$work/$name.tar.gz"
  rm "$work/$name.tar.gz"
  local dir="$src/$name"
  [ -f "$dir/lib/lib$pkg.so" ] || { echo "apt_repo: $name has no lib/lib$pkg.so" >&2; return 1; }

  mkdir -p "$root/DEBIAN" "$root/usr/lib/$triplet" "$root/usr/include/$pkg" "$root/usr/share/doc/$pkg"
  install -m 0644 "$dir/lib/lib$pkg.so" "$root/usr/lib/$triplet/"
  install -m 0644 "$dir/include/"*.h "$root/usr/include/$pkg/"
  install -m 0644 "$dir/LICENSE" "$root/usr/share/doc/$pkg/copyright"
  install -m 0644 "$dir/USAGE.md" "$dir/BUILD_INFO.txt" "$dir/ALGORITHMS.txt" "$root/usr/share/doc/$pkg/"
  cp -R "$dir/licenses" "$root/usr/share/doc/$pkg/licenses"
  chmod -R u=rwX,go=rX "$root/usr"

  local deps=() so glibc cxx
  for so in $(readelf -d "$root/usr/lib/$triplet/lib$pkg.so" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
    deps+=("$(dep_of "$so")")
  done
  cxx=$(cxx_of "$root/usr/lib/$triplet/lib$pkg.so")
  glibc=$(objdump -T "$root/usr/lib/$triplet/lib$pkg.so" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)
  local depends
  depends=$(printf '%s\n' "${deps[@]}" | sort -u | sed -e "s/^libc6\$/libc6 (>= $glibc)/" -e "s/^libstdc++6\$/libstdc++6$cxx/" | paste -sd, - | sed 's/,/, /g')

  {
    echo "Package: $pkg"
    echo "Version: $ver"
    echo "Architecture: $arch"
    echo "Section: libs"
    echo "Priority: optional"
    echo "Maintainer: QudsLab <qudslab@users.noreply.github.com>"
    echo "Installed-Size: $(du -sk "$root/usr" | cut -f1)"
    echo "Depends: $depends"
    echo "Homepage: https://github.com/$repo"
    echo "Description: $title"
    echo " One C library (lib$pkg.so) with the NextSSL C ABI; the header is"
    echo " /usr/include/$pkg/nextssl.h (cc app.c -I/usr/include/$pkg -l$pkg)."
    echo " Early development, not audited. The licenses of every algorithm are in"
    echo " /usr/share/doc/$pkg/licenses."
  } > "$root/DEBIAN/control"

  dpkg-deb --root-owner-group -Zxz --build "$root" "$out/${pkg}_${ver}_${arch}.deb"
  rm -rf "$src" "$root"
}

# A .deb that is in the release already stays as it is: apt must never see two files with one version.
have=$(gh release view "v$ver" --repo "$repo" --json assets --jq '.assets[].name')
published() { # <package> <debian arch>
  grep -qxF "${1}_${ver}_${2}.deb" <<< "$have" || return 1
  gh release download "v$ver" --repo "$repo" --pattern "${1}_${ver}_${2}.deb" --dir "$out"
  echo "${1}_${ver}_${2}.deb: the published file is kept"
}

while read -r platform arch triplet; do
  published nextssl "$arch" || build "$platform" "$arch" "$triplet" main
  published nextssl-copyleft "$arch" || build "$platform" "$arch" "$triplet" copyleft
  for product in commonssl tinyssl; do
    published "$product" "$arch" || build_product "$product" "$platform" "$arch" "$triplet"
  done
done <<< "linux-x64 amd64 x86_64-linux-gnu
linux-arm64 arm64 aarch64-linux-gnu"

cd "$out"
apt-ftparchive packages . > Packages
gzip -9kn Packages
apt-ftparchive \
  -o APT::FTPArchive::Release::Origin=NextSSL \
  -o APT::FTPArchive::Release::Label=NextSSL \
  -o APT::FTPArchive::Release::Suite=stable \
  -o APT::FTPArchive::Release::Codename=nextssl \
  -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
  -o APT::FTPArchive::Release::Description="NextSSL, CommonSSL and TinySSL $ver" \
  release . > Release
gpg --batch --yes --clearsign -o InRelease Release
gpg --batch --yes --armor --detach-sign -o Release.gpg Release
gpg --batch --export > nextssl-archive-keyring.gpg
gpg --batch --verify InRelease
ls -l
