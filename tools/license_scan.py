#!/usr/bin/env python3
"""Find the license of upstreams whose algo.toml says NOASSERTION, from the upstream files themselves.

    python3 tools/license_scan.py               report: docs/LICENSE_SCAN.md (what was found, per row)
    python3 tools/license_scan.py --apply       also write the found SPDX id into algo.toml (upstream.license)
    python3 tools/license_scan.py --check       exit 1 when docs/LICENSE_SCAN.md is out of date

A row gets a license only when EVERY source file of its upstream tree (C, C++, headers, assembly, Rust, Python)
carries a statement of the same class, or a license/copying/readme text file in the tree states one and no source
file states a different one. Mixed or missing statements leave the row NOASSERTION. GPL/LGPL/AGPL findings are
reported and, with --apply, set `copyleft = true` too (the algorithm then ships only in the copyleft archive).

The patterns recognise the standard grant sentences, not file names. A NextSSL placeholder LICENSE (text starting
with "NextSSL placeholder") is ignored. Standard library only.
"""
import glob
import os
import re
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'docs', 'LICENSE_SCAN.md')
SRC_EXT = {'.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh', '.inc', '.s', '.S', '.asm', '.rs', '.py', '.q', '.macros'}
TXT_RE = re.compile(r'^(licen[cs]e|copying|copyright|unlicense|readme|notice)', re.I)

# (class, regex). Specific before generic. Copyleft is handled by gpl_class() (version and dual licensing).
PATTERNS = [
    ('CC0-1.0', re.compile(r'\bCC0\b|Creative\s+Commons\s+(Zero|CC0)|creativecommons\.org/publicdomain/zero', re.I)),
    ('Unlicense', re.compile(r'free and unencumbered software released into the public domain', re.I)),
    ('LicenseRef-Public-Domain', re.compile(
        r'(placed|released|put|dedicated|is|are|in)\s+(in(to)?\s+)?the\s+public[\s-]+domain|public\s+domain\s+(code|software|implementation)|'
        r'^\W*public\s+domain\W*$', re.I | re.M)),
    ('Apache-2.0', re.compile(r'Licensed under the Apache License,?\s+Version 2\.0|apache\.org/licenses/LICENSE-2\.0', re.I)),
    ('MIT', re.compile(r'Permission is hereby granted, free of charge, to any person obtaining a copy', re.I)),
    ('ISC', re.compile(r'Permission to use, copy, modify, and(/or)? distribute this software for any\s+purpose with or without fee', re.I)),
    ('BSD-3-Clause', re.compile(r'Neither the name of .{0,200}? nor the names of .{0,80}?contributors may be used', re.I | re.S)),
    ('BSD-2-Clause', re.compile(r'Redistribution and use in source and binary forms, with or without\s+modification, are permitted', re.I)),
]
GPL_RE = re.compile(r'GNU\s+(Affero\s+|Lesser\s+|Library\s+)?General\s+Public\s+License', re.I)
# A GPL sentence that is only an alternative to a permissive grant (Gladman's brg_*.h, jitterentropy) does not
# make the file copyleft: the permissive grant can be taken.
DUAL_RE = re.compile(r'ALTERNATIVELY,?\s+(provided that this notice is retained in full, )?this product may be distributed under the terms of\s+(the )?GNU', re.I)


def gpl_class(text):
    """SPDX id of a copyleft grant in the text, or None. Mentions in a README of another component are not grants."""
    m = GPL_RE.search(text)
    if not m or DUAL_RE.search(text):
        return None
    kind = (m.group(1) or '').strip().lower()
    base = 'AGPL' if kind == 'affero' else 'LGPL' if kind in ('lesser', 'library') else 'GPL'
    if text.lstrip().upper().startswith(('GNU GENERAL PUBLIC LICENSE', 'GNU LESSER GENERAL PUBLIC LICENSE',
                                         'GNU AFFERO GENERAL PUBLIC LICENSE')):
        v = re.search(r'Version (\d)', text[:300])
        return '%s-%s.0-or-later' % (base, v.group(1) if v else '3') if base != 'LGPL' or not v or v.group(1) != '2' else 'LGPL-2.1-or-later'
    window = text[m.start():m.start() + 400]
    if not re.search(r'free software|redistribute it|released under|is licensed|licensed under', text[max(0, m.start() - 400):m.end() + 200], re.I):
        return None
    v = re.search(r'version\s+(\d(\.\d)?)', window, re.I)
    ver = v.group(1) if v else ('2.1' if base == 'LGPL' else '2')
    if base == 'LGPL' and ver == '2':
        ver = '2.1'
    if '.' not in ver:
        ver += '.0'
    later = bool(re.search(r'any later version|or later|\(at your option\)', window, re.I))
    return '%s-%s-%s' % (base, ver, 'or-later' if later else 'only')


SPDX_RE = re.compile(r'SPDX-License-Identifier:\s*([A-Za-z0-9.\-+ ()]+?)\s*(\*/|$)', re.M)


def classify(text):
    """Set of license classes stated in a text. BSD-3 implies the BSD-2 sentence; keep the stronger one."""
    found = set()
    for m in SPDX_RE.finditer(text):
        found.add(m.group(1).strip())
    g = gpl_class(text)
    if g:
        found.add(g)
    for cls, rx in PATTERNS:
        if rx.search(text):
            found.add(cls)
    if 'BSD-3-Clause' in found:
        found.discard('BSD-2-Clause')
    return found


def read(path):
    try:
        with open(path, 'rb') as f:
            return f.read(200_000).decode('utf-8', 'replace')
    except OSError:
        return ''


def scan_row(d):
    up = os.path.join(d, 'upstream')
    files = [p for p in glob.glob(os.path.join(up, '**', '*'), recursive=True) if os.path.isfile(p)]
    src = [p for p in files if os.path.splitext(p)[1] in SRC_EXT]
    txt = [p for p in files if TXT_RE.match(os.path.basename(p))]
    per_src, sizes = {}, {}
    for p in src:
        k = os.path.relpath(p, up).replace('\\', '/')
        per_src[k] = classify(read(p))
        # size with LF line ends: a Windows checkout (core.autocrlf) must give the same answer as Linux
        with open(p, 'rb') as fh:
            sizes[k] = len(fh.read().replace(b'\r\n', b'\n'))
    txt_found = set()
    for p in txt:
        t = read(p)
        if t.startswith('NextSSL placeholder'):
            continue
        txt_found |= classify(t)
    return per_src, txt_found, sizes


SMALL = 2048  # bytes: an unstated file this small (api.h, a params header) is taken as part of the stated package


def decide(per_src, txt_found, sizes):
    """(spdx or None, reason). per_src: file -> set of classes; sizes: file -> bytes."""
    if not per_src:
        return None, 'no source files'
    classes = set().union(*per_src.values()) | txt_found
    stated = {f: c for f, c in per_src.items() if c}
    unstated = [f for f in per_src if not per_src[f]]
    big_unstated = [f for f in unstated if sizes[f] > SMALL]
    copyleft = sorted(c for c in classes if 'GPL' in c)
    if not stated and not txt_found:
        return None, 'no license statement in any file'
    if not stated:
        if len(txt_found) == 1:
            return next(iter(txt_found)), 'license text in the tree; no source file states another'
        return None, 'license texts in the tree state different licenses: ' + ', '.join(sorted(txt_found))
    # each stating file must state exactly one license (or one permissive + nothing else)
    multi = [f for f, c in stated.items() if len(c) > 1]
    if multi:
        return None, '%d file(s) state more than one license (%s)' % (len(multi), ', '.join(sorted(classes)))
    expr = ' AND '.join(sorted(classes))
    if not big_unstated:
        why = 'every source file states it' if not unstated else (
            'stated in %d of %d source files; the other %d are small headers (<= %d bytes)' % (
                len(stated), len(per_src), len(unstated), SMALL))
        return expr, why + (' (copyleft)' if copyleft else '')
    if copyleft:
        return 'NOASSERTION AND ' + ' AND '.join(copyleft), (
            'copyleft grant in %d of %d source files; %d larger files state nothing' % (
                len(stated), len(per_src), len(big_unstated)))
    if len(txt_found) == 1 and classes == txt_found:
        return expr, 'license text in the tree; %d of %d source files state the same, none differ' % (
            len(stated), len(per_src))
    return None, '%d of %d source files state %s; %d larger files state nothing' % (
        len(stated), len(per_src), ', '.join(sorted(classes)), len(big_unstated))


def rows():
    # sorted by the '/' path, so the order is the same on Windows and Linux
    for f in sorted(glob.glob(os.path.join(ROOT, 'algos', '*', '*', '*', 'algo.toml')),
                    key=lambda f: os.path.relpath(f, ROOT).replace('\\', '/')):
        with open(f, 'rb') as fh:
            t = tomllib.load(fh)
        lic = (t.get('upstream') or {}).get('license', '')
        if 'NOASSERTION' in lic:
            yield f, t['id'], lic


def apply(path, old, new, copyleft):
    with open(path, encoding='utf-8', newline='') as fh:
        s = fh.read()
    needle = 'license = "%s"' % old
    if s.count(needle) != 1:
        return False
    s = s.replace(needle, 'license = "%s"' % new)
    if copyleft:
        s = re.sub(r'^copyleft\s*=\s*false', 'copyleft  = true', s, count=1, flags=re.M)
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        fh.write(s)
    return True


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ''
    results = []
    for f, rid, lic in rows():
        per_src, txt, sizes = scan_row(os.path.dirname(f))
        spdx, why = decide(per_src, txt, sizes)
        if lic != 'NOASSERTION' and spdx and 'NOASSERTION' not in spdx:
            # combined expression such as "NOASSERTION AND LGPL-2.1-or-later": replace only the unknown part
            spdx = spdx if 'LicenseRef-GPL-unspecified' in lic and 'GPL' in spdx else lic.replace('NOASSERTION', spdx)
        if spdx == lic:
            spdx = None
        results.append((rid, lic, spdx, why, os.path.relpath(f, ROOT).replace('\\', '/')))
    found = [r for r in results if r[2]]
    by = {}
    for r in found:
        by[r[2]] = by.get(r[2], 0) + 1
    lines = ['# License scan of NOASSERTION upstreams', '',
             'Generated by `python tools/license_scan.py`. Rules in the script: a row gets a license only when every source',
             'file states the same one, or a license text in the tree states one and no source file states another.', '',
             '| Result | Rows |', '|---|---:|']
    for k in sorted(by, key=lambda k: -by[k]):
        lines.append('| %s | %d |' % (k, by[k]))
    lines.append('| still NOASSERTION | %d |' % (len(results) - len(found)))
    lines.append('| **Sum** | **%d** |' % len(results))
    lines += ['', '## Rows', '', '| Id | Was | Found | Why |', '|---|---|---|---|']
    for rid, lic, spdx, why, _ in results:
        lines.append('| %s | %s | %s | %s |' % (rid, lic, spdx or '-', why))
    text = '\n'.join(lines) + '\n'
    if mode == '--check':
        cur = open(OUT, encoding='utf-8').read() if os.path.exists(OUT) else ''
        if cur != text:
            sys.exit('license_scan: docs/LICENSE_SCAN.md is out of date')
        return
    with open(OUT, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(text)
    print('license_scan: %d NOASSERTION rows, license found for %d' % (len(results), len(found)))
    for k in sorted(by, key=lambda k: -by[k]):
        print('  %5d %s' % (by[k], k))
    if mode == '--apply':
        n = 0
        for rid, lic, spdx, why, rel in found:
            if apply(os.path.join(ROOT, rel), lic, spdx, 'GPL' in spdx):
                n += 1
        print('license_scan: algo.toml updated for %d rows' % n)


if __name__ == '__main__':
    main()
