#!/usr/bin/env python3
"""Keep one GitHub Actions cache entry per job: drop the older entries of a key prefix (CI only).

    python3 tools/ci_cache_gc.py --keep KEY --prefix PREFIX     delete every entry of PREFIX except KEY
    python3 tools/ci_cache_gc.py --drop-prefix PREFIX ...       delete every entry of PREFIX (old schemes)
    python3 tools/ci_cache_gc.py --if-exists KEY --drop-prefix P  the same, only when entry KEY exists (the
                                                                merged entry that replaces the old ones)
    python3 tools/ci_cache_gc.py --dedupe PREFIX ...            per branch and key without its trailing
                                                                -<run id>, keep only the newest entry

Every run saves its cache under a new key (<prefix><run id>): GitHub never overwrites an entry. Without
this the repository held 339 entries, 10.65 GB, over the 10 GB limit (2026-12-05), and GitHub evicted
entries the next run needed, so builds started cold. An entry is deleted only after the entry that
replaces it exists: when KEY is not in the list (its save failed or was skipped), nothing is deleted
and the older entries stay usable.

Needs GH_TOKEN with `actions: write` and GITHUB_REPOSITORY (both set in a workflow). Uses `gh api`.
Standard library only. A failure to list or delete only prints a warning: it never fails the job.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse


def gh(args):
    p = subprocess.run(['gh', 'api'] + args, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or p.stdout.strip())
    return p.stdout


def entries(repo, prefix):
    out, page = [], 1
    while True:
        q = urllib.parse.urlencode({'key': prefix, 'per_page': 100, 'page': page})
        data = json.loads(gh([f'repos/{repo}/actions/caches?{q}']))
        batch = data.get('actions_caches', [])
        # The API matches `key` as a prefix; checked again here.
        out += [e for e in batch if e['key'].startswith(prefix)]
        if len(batch) < 100:
            return out
        page += 1


def delete(repo, e):
    gh(['-X', 'DELETE', f"repos/{repo}/actions/caches/{e['id']}"])
    print(f"[cache-gc] deleted {e['key']} ({e['size_in_bytes'] / 1048576:.0f} MB, {e.get('ref', '')})")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--keep', help='the entry this job just saved')
    ap.add_argument('--prefix', help='with --keep: the prefix whose other entries are deleted')
    ap.add_argument('--drop-prefix', action='append', default=[], help='delete every entry of this prefix')
    ap.add_argument('--if-exists', help='with --drop-prefix: delete only when this entry exists')
    ap.add_argument('--dedupe', action='append', default=[],
                    help='keep only the newest entry per (branch, key without -<run id>) of this prefix')
    a = ap.parse_args()
    if bool(a.keep) != bool(a.prefix):
        ap.error('--keep and --prefix go together')
    if a.keep and not a.keep.startswith(a.prefix):
        ap.error('--keep must start with --prefix')
    repo = os.environ.get('GITHUB_REPOSITORY')
    if not repo:
        sys.exit('GITHUB_REPOSITORY is not set (CI only)')
    try:
        if a.keep:
            es = entries(repo, a.prefix)
            if not any(e['key'] == a.keep for e in es):
                print(f'[cache-gc] {a.keep} not found (not saved in this run): older entries of {a.prefix} kept')
            else:
                for e in es:
                    if e['key'] != a.keep:
                        delete(repo, e)
        if a.if_exists and a.drop_prefix:
            k = a.if_exists
            if not any(e['key'] == k for e in entries(repo, k)):
                print(f'[cache-gc] {k} not found: entries of {", ".join(a.drop_prefix)} kept')
                a.drop_prefix = []
        for p in a.drop_prefix:
            for e in entries(repo, p):
                delete(repo, e)
        for p in a.dedupe:
            groups = {}
            for e in entries(repo, p):
                groups.setdefault((e.get('ref', ''), re.sub(r'-\d+$', '', e['key'])), []).append(e)
            for es in groups.values():
                es.sort(key=lambda e: (e.get('created_at', ''), e['id']))
                for e in es[:-1]:
                    delete(repo, e)
    except (RuntimeError, ValueError, KeyError) as err:
        print(f'[cache-gc] warning: {err}')


if __name__ == '__main__':
    main()
