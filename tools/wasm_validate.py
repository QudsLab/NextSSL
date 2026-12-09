#!/usr/bin/env python3
"""Validate every wasm test module of a cargo build (its JSON artifact messages) with `wasmtime compile`.

Native linkers accept a call whose C declaration and definition disagree (`int f()` vs `void f()`, or a function
defined with no parameters and called with one); on wasm the linked module is then invalid and wasmtime refuses
it ("type mismatch ..."). CI found that only when it listed the tests under wasmtime, after hours of building
(mayo, nts-kem: CI run 48316432811); the local build-only wasm pass (docker/test.sh NEXTSSL_WASM_BUILD=1) did
not run wasmtime at all.
A module is checked once: `<exe>.valid` records the size and mtime of the module that passed, and an unchanged
module is skipped (the whole-catalog test modules take minutes each; checking all of them every run took 30 min
of the 38-min gate on 2026-12-09). Two modules at a time, each compiled at opt-level 0, keep RAM bounded.

    cargo build --tests --target wasm32-wasip1 --message-format=json-render-diagnostics ... > artifacts.json
    python3 tools/wasm_validate.py artifacts.json      exit 1 and one line per invalid module
"""
import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile


def modules(path):
    out = []
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            if not line.startswith('{'):
                continue
            try:
                m = json.loads(line)
            except ValueError:
                continue
            exe = m.get('executable')
            if m.get('reason') == 'compiler-artifact' and m.get('profile', {}).get('test') and exe \
                    and exe.endswith('.wasm'):
                out.append((m['package_id'], exe))
    return out


def stamp_of(exe):
    st = os.stat(exe)
    return f'{st.st_size} {st.st_mtime_ns}'


def checked(exe):
    try:
        with open(exe + '.valid', encoding='utf-8') as f:
            return f.read() == stamp_of(exe)
    except OSError:
        return False


def check(exe, tmp):
    dst = os.path.join(tmp, os.path.basename(exe) + '.cwasm')
    r = subprocess.run(['wasmtime', 'compile', '-O', 'opt-level=0', exe, '-o', dst], capture_output=True, text=True)
    try:
        os.remove(dst)
    except OSError:
        pass
    if r.returncode == 0:
        with open(exe + '.valid', 'w', encoding='utf-8') as f:
            f.write(stamp_of(exe))
        return None
    lines = [x.strip() for x in r.stderr.splitlines() if x.strip()]
    return ' | '.join(lines[:4])


def main():
    every = modules(sys.argv[1])
    mods = [m for m in every if not checked(m[1])]
    bad = []
    with tempfile.TemporaryDirectory() as tmp, \
            concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        for (pkg, exe), err in zip(mods, ex.map(lambda m: check(m[1], tmp), mods)):
            if err:
                bad.append((pkg, exe, err))
    for pkg, exe, err in bad:
        name = pkg.split('#')[-1].split('@')[0]
        print(f'error: invalid wasm module ({name}): {os.path.basename(exe)}: {err}')
    print(f'[wasm-validate] {len(every)} test modules: {len(mods)} checked, {len(every) - len(mods)} unchanged '
          f'since they passed, {len(bad)} invalid')
    return 1 if bad or not every else 0


if __name__ == '__main__':
    sys.exit(main())
