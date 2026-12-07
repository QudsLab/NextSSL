#!/usr/bin/env python3
"""One shared cache per platform, whatever the shard count (owner rule 2026-12-07, CI only).

    python3 tools/ci_cache_merge.py delta KIND DIR STAMP OUT [--full] [--restored LIST]
    python3 tools/ci_cache_merge.py merge KIND BASE DELTA_DIR... [--max-mb N]
    python3 tools/ci_cache_merge.py snapshot DIR LIST

Why: with one cache entry per shard, a crate that moves to another shard (new weights, a new shard
count, macOS 3 -> 5 shards) finds no compiled library and no test result, and is built and tested
again from scratch (run 47675660587: 6-9% C cache hits on macOS and linux-arm64). Now every shard
restores the platform's merged entry (<kind>-<platform>-base-<run>), uploads only what it added
(`delta`, as an artifact), and the platform's cache-merge job folds every shard's delta into a new
merged entry (`merge`). A crate finds its library, objects and passes in any shard.

KIND:
  ccache   nextssl-cbuild C library cache: one directory per library with a `manifest`; the build
           touches the manifest of every entry it stores or hits, so an entry is new or used when its
           manifest is not older than STAMP.
  sccache  object cache: plain files; a file is new when it is not older than STAMP.
  results  testrun.py result cache: *.pass / *.algos.json files; new when not older than STAMP, and
           a file listed in the snapshot (LIST, written right after the restore) that is gone was
           removed by testrun (the crate failed): recorded in `.deleted`, applied by `merge`.

--full: the restored entry was not a merged one (first run after the change, or a fallback): the
whole directory is the delta, so nothing the old per-shard entries held is lost.
--max-mb: after merging, drop the oldest entries until the directory fits (sccache: oldest files;
ccache: entries with the oldest manifest). Results are never dropped by size (a few MB).
Standard library only.
"""
import os
import shutil
import sys


def files_under(root):
    for dirpath, _, names in os.walk(root):
        for n in names:
            yield os.path.join(dirpath, n)


def copy_preserving(src, dst):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copy2(src, dst)


def ccache_entries(root):
    """{relative entry dir: manifest mtime} for every library entry under root."""
    out = {}
    for dirpath, dirnames, names in os.walk(root):
        if 'manifest' in names:
            out[os.path.relpath(dirpath, root)] = os.path.getmtime(os.path.join(dirpath, 'manifest'))
            dirnames[:] = []
        elif os.path.basename(dirpath).startswith('.tmp-'):
            dirnames[:] = []
    return out


def size_of(path):
    return sum(os.path.getsize(f) for f in files_under(path)) if os.path.isdir(path) else 0


def delta(kind, src, stamp_file, out, full, restored):
    stamp = os.path.getmtime(stamp_file) if os.path.exists(stamp_file) else 0.0
    if full:
        stamp = 0.0
    os.makedirs(out, exist_ok=True)
    n = 0
    if not os.path.isdir(src):
        print(f'{kind}: no directory {src}, empty delta')
        return
    if kind == 'ccache':
        for rel, mt in ccache_entries(src).items():
            if mt >= stamp:
                shutil.copytree(os.path.join(src, rel), os.path.join(out, rel), dirs_exist_ok=True)
                n += 1
    else:
        for f in files_under(src):
            if os.path.basename(f).endswith('.tmp'):
                continue
            if os.path.getmtime(f) >= stamp:
                copy_preserving(f, os.path.join(out, os.path.relpath(f, src)))
                n += 1
    gone = []
    if kind == 'results' and restored and os.path.exists(restored):
        with open(restored, encoding='utf-8') as fh:
            before = [ln.strip() for ln in fh if ln.strip()]
        gone = [r for r in before if not os.path.exists(os.path.join(src, r))]
        with open(os.path.join(out, '.deleted'), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(''.join(g + '\n' for g in gone))
    what = 'entries' if kind == 'ccache' else 'files'
    print(f'{kind} delta: {n} {what} ({size_of(out) / 1e6:.0f} MB){" (full: restored entry was not merged)" if full else ""}'
          f'{f", {len(gone)} removed" if kind == "results" else ""}')


def snapshot(src, listfile):
    names = sorted(os.path.relpath(f, src).replace(os.sep, '/') for f in files_under(src)) if os.path.isdir(src) else []
    with open(listfile, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(''.join(n + '\n' for n in names))
    print(f'snapshot: {len(names)} files in {src}')


def merge(kind, base, deltas, max_mb):
    os.makedirs(base, exist_ok=True)
    added = 0
    for d in deltas:
        if not os.path.isdir(d):
            continue
        if kind == 'ccache':
            have = ccache_entries(base)
            for rel, mt in ccache_entries(d).items():
                if rel not in have or mt >= have[rel]:
                    dst = os.path.join(base, rel)
                    if os.path.isdir(dst):
                        shutil.rmtree(dst)
                    shutil.copytree(os.path.join(d, rel), dst)
                    added += 1
        else:
            for f in files_under(d):
                rel = os.path.relpath(f, d)
                if rel == '.deleted':
                    continue
                dst = os.path.join(base, rel)
                if not os.path.exists(dst) or os.path.getmtime(f) >= os.path.getmtime(dst):
                    copy_preserving(f, dst)
                    added += 1
    removed = 0
    if kind == 'results':
        # A crate a shard saw fail is removed, unless another shard recorded a newer pass for it.
        for d in deltas:
            p = os.path.join(d, '.deleted')
            if not os.path.exists(p):
                continue
            t = os.path.getmtime(p)
            with open(p, encoding='utf-8') as fh:
                for rel in (ln.strip() for ln in fh):
                    dst = os.path.join(base, rel)
                    if rel and os.path.exists(dst) and os.path.getmtime(dst) < t:
                        os.remove(dst)
                        removed += 1
    dropped = 0
    if max_mb and kind != 'results':
        limit = max_mb * 1e6
        total = size_of(base)
        if total > limit:
            if kind == 'ccache':
                items = sorted((mt, os.path.join(base, rel)) for rel, mt in ccache_entries(base).items())
                for _, path in items:
                    if total <= limit:
                        break
                    total -= size_of(path)
                    shutil.rmtree(path, ignore_errors=True)
                    dropped += 1
            else:
                items = sorted((os.path.getmtime(f), f) for f in files_under(base))
                for _, f in items:
                    if total <= limit:
                        break
                    total -= os.path.getsize(f)
                    os.remove(f)
                    dropped += 1
    print(f'{kind} merge: {len(deltas)} delta(s), {added} added or newer, {removed} removed (failed), '
          f'{dropped} dropped for size; merged size {size_of(base) / 1e6:.0f} MB')


def main():
    a = sys.argv[1:]
    if len(a) >= 5 and a[0] == 'delta':
        full = '--full' in a
        restored = a[a.index('--restored') + 1] if '--restored' in a else None
        delta(a[1], a[2], a[3], a[4], full, restored)
    elif len(a) >= 3 and a[0] == 'merge':
        max_mb = 0
        if '--max-mb' in a:
            i = a.index('--max-mb')
            max_mb = int(a[i + 1])
            a = a[:i] + a[i + 2:]
        merge(a[1], a[2], a[3:], max_mb)
    elif len(a) == 3 and a[0] == 'snapshot':
        snapshot(a[1], a[2])
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
