#!/usr/bin/env bash
# Signs and publishes one Maven project to Maven Central (ci.yml, publish-maven and publish-products-maven):
#   tools/maven_publish.sh DIR ARTIFACT VERSION
# Reads MAVEN_USERNAME, MAVEN_PASSWORD and MAVEN_GPG_KEY (secrets of the environment `release`). A version that is on
# Maven Central already is left alone.
set -euo pipefail
cd "$1"
artifact="$2" ver="$3"
if curl -fsSo /dev/null "https://repo1.maven.org/maven2/io/github/qudslab/$artifact/$ver/$artifact-$ver.pom"; then echo "$artifact $ver is on Maven Central already"; exit 0; fi
for v in MAVEN_USERNAME MAVEN_PASSWORD MAVEN_GPG_KEY; do [ -n "${!v}" ] || { echo "::error::secret $v is not set in the environment release"; exit 1; }; done
# a byte order mark that a Windows shell put in front of a secret is removed; the rest stays masked in the log
clean() { local v=${!1#$'\xef\xbb\xbf'} l; while IFS= read -r l; do [ -z "$l" ] || echo "::add-mask::$l"; done <<< "$v"; export "$1=$v"; }
for v in MAVEN_USERNAME MAVEN_PASSWORD MAVEN_GPG_KEY; do clean $v; done
# Sonatype looks the public key up on a key server: put it there first and wait until it is served
export GNUPGHOME="$RUNNER_TEMP/gpg"; mkdir -p -m 700 "$GNUPGHOME"
gpg --batch --quiet --import <<< "$MAVEN_GPG_KEY"
fpr=$(gpg --batch --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}')
gpg --batch --armor --export "$fpr" > "$RUNNER_TEMP/public.asc"
find="https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x$fpr"
for i in $(seq 1 20); do
  if curl -fsS "$find" | grep -q 'BEGIN PGP PUBLIC KEY'; then echo "public key $fpr is on the key server"; break; fi
  [ "$i" -lt 20 ] || { echo "::error::public key $fpr did not reach keyserver.ubuntu.com"; exit 1; }
  curl -fsS -o /dev/null --data-urlencode "keytext@$RUNNER_TEMP/public.asc" https://keyserver.ubuntu.com/pks/add || true
  sleep 15
done
python3 -c 'import json,sys; print(json.dumps({"keytext": sys.stdin.read()}))' < "$RUNNER_TEMP/public.asc" |
  curl -fsS -o /dev/null -H 'Content-Type: application/json' -d @- https://keys.openpgp.org/vks/v1/upload || true
# a new key takes some minutes until Sonatype sees it; only that error is tried again
for i in 1 2 3 4 5 6; do
  rc=0; mvn -B -Pcentral deploy 2>&1 | tee "$RUNNER_TEMP/mvn.log" || rc=$?
  [ "$rc" != 0 ] || exit 0
  grep -q 'Could not find a public key' "$RUNNER_TEMP/mvn.log" || exit "$rc"
  [ "$i" = 6 ] || sleep 400
done
exit 1
