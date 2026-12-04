#!/bin/sh
# Every 60 s: writes one progress line per container to target/progress.log (local disk), and drops the Docker VM page cache
# whenever it exceeds 3 GB, so the VM never holds RAM that Windows needs (owner order 2026-12-02).
# Usage: sh tools/progress_log.sh   (run in the background; exits when no container is running)
out=target/progress.log
while :; do
  ids=$(docker ps -q 2>/dev/null)
  [ -z "$ids" ] && { echo "$(date +%H:%M:%S) no container running" >> $out; exit 0; }
  first=
  for c in $ids; do
    [ -z "$first" ] && first=$c
    n=$(docker inspect -f '{{.Name}}' $c | tr -d /)
    r=$(docker exec $c sh -c "cd /tmp/target/debug/build 2>/dev/null && find . -maxdepth 3 -type d -name out -mmin -1 | wc -l; ps -eo args --sort=-pcpu | grep -o 'nextssl-algo-[a-z0-9-]*' | head -1" 2>/dev/null | tr '\n' ' ')
    echo "$(date +%H:%M:%S) $n out-dirs-touched-last-min/active: $r" >> $out
  done
  cache=$(docker exec $first sh -c "awk '/^Cached:/{print int(\$2/1024)}' /proc/meminfo" 2>/dev/null)
  if [ -n "$cache" ] && [ "$cache" -gt 3072 ]; then
    docker run --rm --privileged --pid=host nextssl-test:ci sh -c 'sync; echo 3 > /proc/sys/vm/drop_caches' >/dev/null 2>&1
    echo "$(date +%H:%M:%S) VM page cache was ${cache} MB, dropped" >> $out
  fi
  sleep 60
done
