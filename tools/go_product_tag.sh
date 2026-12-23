#!/usr/bin/env bash
# Publishes the Go module github.com/QudsLab/NextSSL/<product> (ci.yml, publish-products-go):
#   bash tools/go_product_tag.sh DIR PRODUCT VERSION [--no-push]     DIR = the package made by tools/product_lang.py
# A Go module version is a git tag <product>/v<version>. The tag points to a commit of its own, without parent, that
# holds only <product>/: the module carries the native libraries, and those are never added to a branch.
# An existing tag is left alone (a version is published once, and the Go checksum database remembers it).
set -euo pipefail
dir=$(cd "$1" && pwd) product="$2" ver="$3" push="${4:-}"
tag="$product/v$ver"
[ "$(basename "$dir")" = "$product" ] || { echo "go_product_tag: $dir is not the directory of $product" >&2; exit 1; }
grep -qx "module github.com/QudsLab/NextSSL/$product" "$dir/go.mod" || { echo "go_product_tag: wrong module in $dir/go.mod" >&2; exit 1; }
grep -qF "\"version\": \"$ver\"" "$dir/abi.json" || { echo "go_product_tag: $dir is not version $ver" >&2; exit 1; }
if [ "$push" != --no-push ] && git ls-remote --exit-code --tags origin "refs/tags/$tag" > /dev/null; then echo "$tag exists"; exit 0; fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
gitdir=$(git rev-parse --absolute-git-dir)
g() { GIT_INDEX_FILE="$tmp/index" git --git-dir="$gitdir" --work-tree="$(dirname "$dir")" -c core.autocrlf=false "$@"; }
(cd "$(dirname "$dir")" && g add -f -- "$product")
# the tree must hold the files byte for byte: no line-ending conversion of a library or a license
(cd "$(dirname "$dir")" && g ls-files -s -- "$product" | while read -r _ blob _ path; do
  [ "$(git hash-object --no-filters -- "$path")" = "$blob" ] || { echo "go_product_tag: $path was changed by git" >&2; exit 1; }
done)
tree=$(g write-tree)
commit=$(GIT_AUTHOR_NAME='github-actions[bot]' GIT_AUTHOR_EMAIL='41898282+github-actions[bot]@users.noreply.github.com' \
  GIT_COMMITTER_NAME='github-actions[bot]' GIT_COMMITTER_EMAIL='41898282+github-actions[bot]@users.noreply.github.com' \
  git commit-tree "$tree" -m "Go module $product $ver")
git tag "$tag" "$commit"
echo "$tag = $commit"
[ "$push" != --no-push ] || exit 0
git push origin "refs/tags/$tag"
curl -fsS "https://proxy.golang.org/github.com/!quds!lab/!next!s!s!l/$product/@v/v$ver.info" || true
