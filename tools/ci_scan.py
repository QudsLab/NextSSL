#!/usr/bin/env python3
"""Static checks run by the CI guard (layer 0) and by fasttest before any compile: error classes
that earlier CI runs found only after an hour of building, caught in seconds from the source.

    python3 tools/ci_scan.py            exit 1 and one line per finding when a check fails

Checks
  ignore-reason   every `#[ignore]` on a test says why: `#[ignore = "..."]`. tools/testrun.py lists
                  ignored tests in the report; a bare #[ignore] would hide a test without a reason.
  copied-kat      an expected-output hex string (32+ hex digits) of one algorithm family's glue.rs
                  appears in another family's glue.rs: run 47505442363 found 9 block ciphers testing
                  against LOKI97's vectors. Inputs (byte ramps, repeated patterns, one-bit and
                  constant strings) are not counted. Families that share a published vector on purpose
                  are listed in tools/ci_scan_allow.txt with the reason.

Standard library only; reads algos/*/*/*/glue.rs.
"""
import collections
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALLOW = os.path.join(ROOT, 'tools', 'ci_scan_allow.txt')
HEX = re.compile(r'"([0-9a-fA-F]{32,})"')
IGNORE_BARE = re.compile(r'#\[ignore\]')


RERUN = re.compile(r'rerun-if-changed=([^"\s{}]+)"')


def input_like(h):
    """Typical test inputs that many unrelated vectors share: not evidence of a copied vector."""
    h = h.lower()
    if len(set(h)) <= 2:
        return True
    if len(h) % 2:
        return False
    b = bytes.fromhex(h)
    if len(set(b)) <= 2:
        return True
    steps = {(b[i + 1] - b[i]) % 256 for i in range(len(b) - 1)}
    if len(steps) == 1:
        return True
    for k in range(1, min(16, len(b) // 2) + 1):  # a pattern repeated at least twice
        if all(b[i] == b[i % k] for i in range(len(b))):
            return True
    return False


def family(path):
    parts = os.path.relpath(path, ROOT).replace(os.sep, '/').split('/')
    return f'{parts[1]}/{parts[2]}'


def load_allow():
    allow = set()
    if os.path.exists(ALLOW):
        for line in open(ALLOW, encoding='utf-8'):
            line = line.split('#', 1)[0].strip()
            if line:
                allow.add(tuple(sorted(line.split())))
    return allow


def main():
    findings = []
    where = collections.defaultdict(set)
    glues = sorted(glob.glob(os.path.join(ROOT, 'algos', '*', '*', '*', 'glue.rs')))
    for p in glues:
        rel = os.path.relpath(p, ROOT).replace(os.sep, '/')
        text = open(p, encoding='utf-8', errors='replace').read()
        for n, line in enumerate(text.splitlines(), 1):
            if IGNORE_BARE.search(line):
                findings.append(f'ignore-reason {rel}:{n}: #[ignore] without a reason; write #[ignore = "why"]')
        for h in set(HEX.findall(text)):
            if not input_like(h):
                where[h.lower()].add(family(p))
    allow = load_allow()
    pairs = collections.defaultdict(list)
    for h, fams in where.items():
        if len(fams) > 1:
            fams = tuple(sorted(fams))
            if fams not in allow:
                pairs[fams].append(h)
    for fams, hs in sorted(pairs.items()):
        findings.append(f"copied-kat {' + '.join(fams)}: {len(hs)} expected value(s) in common, e.g. {hs[0][:32]}...; "
                        f"use each algorithm's own published vectors, or list the families in "
                        f"tools/ci_scan_allow.txt with the reason")
    # A rerun-if-changed path that does not exist makes cargo run the build script on every build, and every
    # whole-catalog crate (registry, ffi, root) relinks after it (bash256/384/512 and chacha20-ossl, 2026-12-17:
    # 35 min of wasm module checks per gate). A path guarded by `Path::new("<p>").exists()` is fine.
    for b in sorted(glob.glob(os.path.join(ROOT, 'algos', '*', '*', '*', 'build.rs'))
                    + glob.glob(os.path.join(ROOT, 'crates', '*', 'build.rs'))):
        d = os.path.dirname(b)
        text = open(b, encoding='utf-8', errors='replace').read()
        for m in RERUN.finditer(text):
            path = m.group(1)
            if f'Path::new("{path}").exists()' in text[max(0, m.start() - 160):m.start()]:
                continue
            if not os.path.exists(os.path.join(d, path)):
                rel = os.path.relpath(b, ROOT).replace(os.sep, '/')
                findings.append(f'rerun-missing {rel}: rerun-if-changed={path} does not exist, so the build script '
                                f'runs on every build; remove it or guard it')
    for f in findings:
        print(f)
    print(f'[ci-scan] {len(glues)} glue files, {len(findings)} finding(s)')
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
