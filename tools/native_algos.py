#!/usr/bin/env python3
"""Per-algorithm native libraries: one small shared library per algorithm, for users who cherry-pick algorithms.

Each library is the generic NextSSL C ABI (crates/nextssl-ffi: `nextssl_root_*`, `nextssl_*_with`, the JSON metadata
calls) over a table that holds only that algorithm (plus `os-entropy`, which key generation draws from). It is the
same build as the per-algorithm wasm modules (tools/wasm_algos.py, feature `one-table`), for a native target, so
the linker keeps that algorithm's code and nothing else of the catalog. Every library has the same exports. Call
`nextssl_module_init()` once after loading it; `nextssl_selftest()` runs one round trip of its algorithm.

    python3 tools/native_algos.py (--ids ID,ID | --profile commonssl|tinyssl|products) [--target TRIPLE] [--out DIR]

--profile takes the profile's core ids and their fast crates (profiles/<name>.toml [core] and [impl]); `products`
is both profiles. Every library is built in release mode with fat LTO (as tools/product_build.py builds the
product libraries), self-tested when the target runs on this machine, and listed in DIR/native-index.json (id,
file, bytes, sha256, license, selftest). Exit 1 unless every requested algorithm has a library that passes.

The build workspace is generated (tools/wasm_algos.py gen) under target/native-algos and never committed. Rust
objects are shared with the product builds (target/products), so algorithms already built there are reused.
"""
import argparse
import ctypes
import hashlib
import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tomllib

import wasm_algos

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORK = ROOT / 'target/native-algos'
TARGET_DIR = ROOT / 'target/products'


def profile_ids(name):
    names = ['commonssl', 'tinyssl'] if name == 'products' else [name]
    ids = []
    for n in names:
        p = tomllib.loads((ROOT / 'profiles' / f'{n}.toml').read_text(encoding='utf-8'))
        for v in p['core'].values():
            ids += v
        ids += list(p.get('impl', {}).values())
    return sorted(set(ids))


def lib_name(pkg, target):
    stem = pkg.replace('-', '_')
    t = target or ''
    if os.name == 'nt' and not t or 'windows' in t:
        return f'{stem}.dll'
    if sys.platform == 'darwin' and not t or 'apple' in t:
        return f'lib{stem}.dylib'
    return f'lib{stem}.so'


def out_name(aid, target):
    ext = pathlib.Path(lib_name('x', target)).suffix
    return f'nextssl-{aid}{ext}'


def licenses():
    """id -> SPDX license of its upstream (docs/algo.generated.json)."""
    doc = json.loads((ROOT / 'docs/algo.generated.json').read_text(encoding='utf-8'))
    out = {}
    for a in doc['algorithms']:
        up = a.get('upstream') or {}
        out[a['id']] = up.get('license', '') if isinstance(up, dict) else ''
    return out


def selftest(path):
    """0 ok, -1 kind not driven by the selftest (the library loads and initialises), else the error code."""
    lib = ctypes.CDLL(str(path))
    lib.nextssl_selftest.restype = ctypes.c_int32
    return int(lib.nextssl_selftest())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--ids', help='comma-separated algorithm ids')
    g.add_argument('--profile', choices=['commonssl', 'tinyssl', 'products'])
    ap.add_argument('--target', help='rustc target triple (default: host)')
    ap.add_argument('--out', default=str(ROOT / 'target/native-algos-out'), help='output directory')
    a = ap.parse_args()

    ids = a.ids.split(',') if a.ids else profile_ids(a.profile)
    known = {e[0] for e in wasm_algos.entries()}
    missing = [i for i in ids if i not in known]
    if missing:
        sys.exit(f'native_algos: not in the registry: {", ".join(missing)}')
    wasm_algos.gen(WORK, 'only:' + ','.join(ids))
    # the module crates are named after the wasm build; the files are renamed below
    pkgs = {i: f'nsl-wasm-{i}' for i in ids}

    env = dict(os.environ, CARGO_TARGET_DIR=str(TARGET_DIR), CARGO_PROFILE_RELEASE_LTO='fat',
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS='1', CARGO_PROFILE_RELEASE_OPT_LEVEL='3',
               CARGO_PROFILE_RELEASE_STRIP='symbols')
    cmd = ['cargo', 'build', '--release', '--offline', '--manifest-path', str(WORK / 'Cargo.toml'),
           '--workspace', '--keep-going']
    if a.target:
        cmd += ['--target', a.target]
    r = subprocess.run(cmd, env=env)
    built = TARGET_DIR / (a.target or '') / 'release'

    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    lic = licenses()
    host = not a.target or a.target.startswith(platform.machine().lower().replace('amd64', 'x86_64'))
    mods, bad = [], []
    for i in ids:
        src = built / lib_name(pkgs[i], a.target)
        if not src.is_file():
            bad.append(f'{i}: not built')
            continue
        dst = out / out_name(i, a.target)
        shutil.copyfile(src, dst)
        data = dst.read_bytes()
        st = selftest(dst) if host else None
        if st not in (0, -1, None):
            bad.append(f'{i}: selftest error {st}')
        mods.append({'id': i, 'file': dst.name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                     'license': lic.get(i, ''), 'selftest': {0: 'ok', -1: 'loads (kind not driven)', None: 'not run'}.get(st, f'error {st}')})
    index = {'target': a.target or 'host', 'modules': mods}
    (out / 'native-index.json').write_text(json.dumps(index, indent=1) + '\n', encoding='utf-8', newline='\n')
    total = sum(m['bytes'] for m in mods)
    print(f'native_algos: {len(mods)} of {len(ids)} libraries in {out}, {total / 1e6:.1f} MB together'
          f' (largest {max((m["bytes"] for m in mods), default=0) / 1e6:.2f} MB)')
    for b in bad:
        print('  FAIL', b)
    return 1 if bad or r.returncode else 0


if __name__ == '__main__':
    sys.exit(main())
