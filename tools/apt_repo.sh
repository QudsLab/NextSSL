#!/usr/bin/env bash
# Debian/Ubuntu packages of a release and a signed flat apt repository, as files of the GitHub release
# (ci.yml, job publish-apt). Users point apt at https://github.com/QudsLab/NextSSL/releases/latest/download ./
# so `apt upgrade` always follows the newest release.
#
#   nextssl           the library (libnextssl_ffi.so), nextssl.h, the licenses; every algorithm that is not GPL/LGPL
#   nextssl-copyleft  the same with the GPL/LGPL algorithms; replaces nextssl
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
  local deps=() so glibc
  for so in $(readelf -d "$root/usr/lib/$triplet/libnextssl_ffi.so" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
    deps+=("$(dep_of "$so")")
  done
  glibc=$(objdump -T "$root/usr/lib/$triplet/libnextssl_ffi.so" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)
  local depends
  depends=$(printf '%s\n' "${deps[@]}" | sort -u | sed "s/^libc6\$/libc6 (>= $glibc)/" | paste -sd, - | sed 's/,/, /g')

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

build linux-x64 amd64 x86_64-linux-gnu main
build linux-x64 amd64 x86_64-linux-gnu copyleft
build linux-arm64 arm64 aarch64-linux-gnu main
build linux-arm64 arm64 aarch64-linux-gnu copyleft

cd "$out"
apt-ftparchive packages . > Packages
gzip -9kn Packages
apt-ftparchive \
  -o APT::FTPArchive::Release::Origin=NextSSL \
  -o APT::FTPArchive::Release::Label=NextSSL \
  -o APT::FTPArchive::Release::Suite=stable \
  -o APT::FTPArchive::Release::Codename=nextssl \
  -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
  -o APT::FTPArchive::Release::Description="NextSSL $ver" \
  release . > Release
gpg --batch --yes --clearsign -o InRelease Release
gpg --batch --yes --armor --detach-sign -o Release.gpg Release
gpg --batch --export > nextssl-archive-keyring.gpg
gpg --batch --verify InRelease
ls -l
