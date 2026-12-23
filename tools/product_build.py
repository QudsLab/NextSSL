#!/usr/bin/env python3
"""Build one product library (CommonSSL or TinySSL) for this machine and report its size.

    python tools/product_build.py commonssl [--target TRIPLE] [--json OUT.json]

A product is the NextSSL C ABI built with only its profile (profiles/<product>.toml `[core]` ids and their
fast crates, through the generated `<product>` cargo feature) plus TLS 1.3 (crates/nextssl-tls). The crate
crates/<product> is built alone, never inside a workspace-wide build (cargo would unify features and pull
in `full`). Output: target/products/dist/<product>/<platform>/ with the libraries, nextssl.h and SIZES.json.

Builds go to target/products (shared by both products; the algorithm crates are built once).
"""
import argparse
import json
import tomllib
import os
import pathlib
import platform
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PRODUCTS = ('commonssl', 'tinyssl')


def host_platform(target):
    if target:
        return target
    m = platform.machine().lower()
    arch = {'amd64': 'x64', 'x86_64': 'x64', 'arm64': 'arm64', 'aarch64': 'arm64'}.get(m, m)
    osn = {'win32': 'windows', 'linux': 'linux', 'darwin': 'macos'}.get(sys.platform, sys.platform)
    return f'{osn}-{arch}'


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('product', choices=PRODUCTS)
    ap.add_argument('--target', help='rustc target triple (default: host)')
    ap.add_argument('--json', help='also write the sizes here')
    a = ap.parse_args()

    tdir = ROOT / 'target' / 'products'
    # The crate is an rlib in workspace builds (see its Cargo.toml); the product libraries are asked for here.
    wasm = (a.target or '').startswith('wasm32')
    cmd = ['cargo', 'rustc', '-p', a.product, '--release', '--locked', '--target-dir', str(tdir), '--crate-type', 'cdylib']
    if not wasm:  # wasm (tools/product_wasm.sh, the npm and JSR packages): one module, no static library
        cmd += ['--crate-type', 'staticlib']
    if a.target:
        cmd += ['--target', a.target]
    # Products are size-sensitive: whole-program LTO and one codegen unit (only for this build; panics stay
    # unwinding, the C ABI turns them into NEXTSSL_ERR_PANIC).
    env = dict(os.environ, CARGO_PROFILE_RELEASE_LTO='fat', CARGO_PROFILE_RELEASE_CODEGEN_UNITS='1',
               CARGO_PROFILE_RELEASE_OPT_LEVEL='s',
               CARGO_PROFILE_RELEASE_STRIP=os.environ.get('NEXTSSL_PRODUCT_STRIP', 'symbols'))
    # NEXTSSL_PRODUCT_STRIP=none keeps the symbols, for reading tools/ct reports (never for a release).
    # strip: the debug symbol table (Linux .so 5.5 MB -> under 5 MB in CI run 49588677856); the exported
    # nextssl_* symbols stay (dynamic symbol table). Windows keeps its symbols in the .pdb anyway.
    # Size first (opt-level s, also for the C code: cc follows cargo's OPT_LEVEL), except the fast crates the
    # product names in [impl] (OpenSSL assembly, libcrux, libaegis, ...), which keep opt-level 3: they carry
    # the speed (docs/bench.json), the portable crates the breadth.
    prof = tomllib.loads((ROOT / 'profiles' / f'{a.product}.toml').read_text(encoding='utf-8'))
    for fast in sorted(set(prof.get('impl', {}).values())):
        cmd += ['--config', f'profile.release.package."nextssl-algo-{fast}".opt-level=3']
    print('+', ' '.join(cmd), '(release with LTO)', flush=True)
    r = subprocess.run(cmd, cwd=ROOT, env=env)
    if r.returncode != 0:
        return r.returncode

    rel = tdir / (a.target or '') / 'release'
    p = a.product
    names = [f'{p}.dll', f'{p}.dll.lib', f'{p}.lib', f'lib{p}.so', f'lib{p}.dylib', f'lib{p}.a', f'{p}.wasm']
    out = tdir / 'dist' / p / host_platform(a.target)
    if out.exists():
        shutil.rmtree(out)
    (out / 'lib').mkdir(parents=True)
    (out / 'include').mkdir()
    sizes = {}
    for n in names:
        f = rel / n
        if f.is_file():
            shutil.copy2(f, out / 'lib' / n)
            sizes[n] = f.stat().st_size
    if not sizes:
        print(f'product_build: no {p} library in {rel}', file=sys.stderr)
        return 1
    shutil.copy2(ROOT / 'crates/nextssl-ffi/include/nextssl.h', out / 'include' / 'nextssl.h')
    doc = {'product': p, 'platform': host_platform(a.target), 'bytes': sizes}
    (out / 'SIZES.json').write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
    for n, b in sizes.items():
        print(f'{n:24} {b:>12,} bytes  ({b / 1048576:.2f} MiB)')
    print(f'sum {sum(sizes.values()):,} bytes in {out.relative_to(ROOT)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
