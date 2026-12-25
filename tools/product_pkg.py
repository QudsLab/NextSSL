#!/usr/bin/env python3
"""Release archives and Python wheels of the products CommonSSL and TinySSL (profiles/<product>.toml).

The product libraries are small (targets: TinySSL 5 MB, CommonSSL 10 MB per platform), so every package
carries its binary: nothing is downloaded at run time, and the wheel's library is byte-identical to the one in
the GitHub release archive (its SHA-256 is in the wheel's RECORD and in the release's SHA256SUMS).

    python3 tools/product_pkg.py version                  the version, the same as NextSSL (release_info.py)
    python3 tools/product_pkg.py archive PRODUCT PLATFORM after tools/product_build.py PRODUCT: checks the size
                                                          limit and writes dist/<product>-<version>-<platform>.tar.gz
    python3 tools/product_pkg.py wheels DIST OUT          one wheel per product archive in DIST, written to OUT
    python3 tools/product_pkg.py check-wheel WHEEL        installs nothing: loads the library inside the wheel
                                                          and runs a hash, an AEAD and an ML-KEM round trip
"""
import base64
import csv
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tools'))
import release_info  # noqa: E402

PRODUCTS = {
    # name, size target of the shared library in bytes (owner decision 2026-12-15), Python summary
    'tinyssl': ('TinySSL', 5_000_000,
                'TinySSL (Tiny Super Secure Layer): small post-quantum TLS 1.3 and crypto library'),
    'commonssl': ('CommonSSL', 10_000_000,
                  'CommonSSL (Common Standard Security Library): standard post-quantum TLS 1.3 and crypto library'),
}
LIBNAMES = {'linux': 'lib{p}.so', 'macos': 'lib{p}.dylib', 'windows': '{p}.dll'}
# Platform tags of the wheels. Linux: the glibc of the CI runner that builds the library (ubuntu-24.04: 2.39).
WHEEL_TAGS = {
    'linux-x64': 'manylinux_2_39_x86_64',
    'linux-arm64': 'manylinux_2_39_aarch64',
    'windows-x64': 'win_amd64',
    'windows-arm64': 'win_arm64',
    'macos-arm64': 'macosx_11_0_arm64',
}


def version():
    return release_info.load()[0]


def product_ids(product):
    """Algorithm ids built into the product: the registry feature of the same name (cargo xtask gen)."""
    toml = (ROOT / 'crates/nextssl-registry/Cargo.toml').read_text(encoding='utf-8')
    m = re.search(rf'(?m)^{product} = \[(.*)\]$', toml)
    if not m:
        sys.exit(f'product_pkg: no feature {product} in crates/nextssl-registry/Cargo.toml')
    crates = re.findall(r'"dep:nextssl-algo-([^"]+)"', m.group(1))
    gen = json.loads((ROOT / 'docs/algo.generated.json').read_text(encoding='utf-8'))
    gen = gen.get('algorithms', gen)
    by_dir = {pathlib.PurePosixPath(a['dir']).name: a['id'] for a in gen}
    return sorted(by_dir.get(c, c) for c in crates)


def archive(product, platform):
    ver = version()
    title, limit, _ = PRODUCTS[product]
    src = ROOT / 'target/products/dist' / product / platform
    lib = src / 'lib' / LIBNAMES[platform.split('-')[0]].format(p=product)
    if not lib.is_file():
        sys.exit(f'product_pkg: {lib} missing (run tools/product_build.py {product} first)')
    size = lib.stat().st_size
    if size > limit:
        # a target, not a hard limit (docs/DECISIONS.md, "Library sizes are targets"): said, never hidden
        print(f'::notice::product_pkg: {lib.name} is {size:,} bytes, over the {title} size target of {limit:,}')
    name = f'{product}-{ver}-{platform}'
    stage = ROOT / 'dist-stage' / name
    shutil.rmtree(ROOT / 'dist-stage', ignore_errors=True)
    shutil.copytree(src / 'lib', stage / 'lib')
    shutil.copytree(src / 'include', stage / 'include')
    shutil.copy2(ROOT / 'LICENSE', stage / 'LICENSE')
    shutil.copy2(ROOT / 'docs/bindings/c-abi.md', stage / 'USAGE.md')
    ids = product_ids(product)
    (stage / 'licenses').mkdir()
    for i in ids:
        d = ROOT / 'licenses' / i
        if d.is_dir():
            shutil.copytree(d, stage / 'licenses' / i)
    (stage / 'ALGORITHMS.txt').write_text('\n'.join(ids) + '\n', encoding='utf-8', newline='\n')
    commit = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    run = f"{os.environ.get('GITHUB_SERVER_URL', 'local')}/{os.environ.get('GITHUB_REPOSITORY', '')}" \
          f"/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}"
    (stage / 'BUILD_INFO.txt').write_text(
        f'{title} {ver}\ncommit {commit}\nplatform {platform}\nalgorithms {len(ids)}\n'
        f'library {lib.name} {size} bytes (target {limit})\nbuilt by {run}\n', encoding='utf-8', newline='\n')
    out = ROOT / 'dist'
    out.mkdir(exist_ok=True)
    with tarfile.open(out / f'{name}.tar.gz', 'w:gz') as t:
        t.add(stage, arcname=name)
    print(f'product_pkg: dist/{name}.tar.gz ({len(ids)} algorithms, {lib.name} {size:,} bytes)')


PY_INIT = '''"""{title} for Python: {summary}.

The native library is inside this wheel (nothing is downloaded); it is byte-identical to the one in the GitHub
release {product}-v{version}. Every C function is reachable as {product}.call('<name without nextssl_>', ...);
see the C ABI reference (https://github.com/QudsLab/NextSSL/blob/main/docs/bindings/c-abi.md).

    import {product}
    {product}.hash('sha3-512', b'abc')
    pk, sk = {product}.kem_keygen('ml-kem-1024')
    ct, ss = {product}.kem_encaps('ml-kem-1024', pk)
    vk, sk2 = {product}.sign_keygen('ml-dsa-87')
    assert {product}.verify('ml-dsa-87', vk, b'm', {product}.sign('ml-dsa-87', sk2, b'm'))

Early development: not audited, not for production.
"""
import json as _json

from ._easy import (Signer, decrypt, default_algorithm, encrypt, hash_label, hash_label_verify, kem_decaps,
                    kem_encaps, kem_keygen, mac, random, sign, sign_keygen, verify)
from ._ffi import Library, NextsslError, library

__version__ = {version!r}
__all__ = ['__version__', 'NextsslError', 'Library', 'library', 'call', 'hash', 'hash_label',
           'hash_label_verify', 'default_algorithm', 'algorithms', 'info',
           'abi_version', 'random', 'mac', 'encrypt', 'decrypt', 'kem_keygen', 'kem_encaps', 'kem_decaps',
           'sign_keygen', 'sign', 'verify', 'Signer']


def call(name, *args):
    """Call nextssl_<name> of the bundled library (see Library.call)."""
    return library().call(name, *args)


def hash(alg, data, params=None):  # noqa: A001 (mirrors the C ABI name)
    """Digest of `data`."""
    return call('hash_with', alg, params, data)[0]


def algorithms(kind=None):
    """Every algorithm of this library as a list of dicts (optionally of one kind, e.g. 'kem')."""
    return _json.loads(call('algorithms_json', kind)[0])['algorithms']


def info(alg):
    """Metadata of one algorithm."""
    return _json.loads(call('algorithm_info_json', alg)[0])


def abi_version():
    return call('abi_version')
'''

PY_NATIVE = '''"""The library bundled in this wheel ({product}_LIBRARY overrides it with a library of your own)."""
import os
import pathlib


def library_path(copyleft=False):
    if copyleft:
        raise OSError('{title} holds no copyleft algorithms')
    override = os.environ.get('{env}_LIBRARY')
    if override:
        return pathlib.Path(override)
    return pathlib.Path(__file__).resolve().parent / {libname!r}
'''


def _record_line(path, data):
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
    return [path, f'sha256={digest}', str(len(data))]


def wheel(arch, out):
    """One platform wheel from one product archive."""
    m = re.fullmatch(r'(tinyssl|commonssl)-(\d+\.\d+\.\d+)-([a-z]+-[a-z0-9]+)\.tar\.gz', arch.name)
    if not m:
        sys.exit(f'product_pkg: {arch.name} is not a product archive')
    product, ver, platform = m.groups()
    title, _, summary = PRODUCTS[product]
    libname = LIBNAMES[platform.split('-')[0]].format(p=product)
    with tarfile.open(arch) as t:
        members = {pathlib.PurePosixPath(x.name).relative_to(f'{product}-{ver}-{platform}').as_posix(): x
                   for x in t.getmembers() if x.isfile()}
        lib = t.extractfile(members[f'lib/{libname}']).read()
        license_text = t.extractfile(members['LICENSE']).read()
        lic = {k: t.extractfile(v).read() for k, v in members.items() if k.startswith('licenses/')}
    ffi = (ROOT / 'packaging/pypi/nextssl/src/nextssl/_ffi.py').read_text(encoding='utf-8')
    ffi = ffi.replace('downloaded and verified on first use', 'bundled in this wheel')
    abi = (ROOT / 'packaging/pypi/nextssl/src/nextssl/_abi.py')
    if not abi.is_file():
        subprocess.run([sys.executable, str(ROOT / 'tools/pypi_pkg.py'), '--abi-only'], check=True)
    files = {
        f'{product}/__init__.py': PY_INIT.format(title=title, summary=summary, product=product,
                                                 version=ver).encode(),
        f'{product}/_ffi.py': ffi.encode(),
        f'{product}/_easy.py': (ROOT / 'packaging/pypi/nextssl/src/nextssl/_easy.py').read_bytes(),
        f'{product}/_abi.py': abi.read_bytes(),
        f'{product}/_native.py': PY_NATIVE.format(product=product, title=title, env=product.upper(),
                                                  libname=libname).encode(),
        f'{product}/{libname}': lib,
    }
    dist_info = f'{product}-{ver}.dist-info'
    readme = (f'# {title}\n\n{summary}. Part of [NextSSL](https://github.com/QudsLab/NextSSL).\n\n'
              f'The native library ({len(lib):,} bytes) is inside this wheel; nothing is downloaded at run time.\n\n'
              f'```python\nimport {product}\nprint({product}.hash("sha3-512", b"abc").hex())\n'
              f'print(len({product}.algorithms()), "algorithms")\n```\n\n'
              'Early development: not audited, not for production use.\n')
    meta = (f'Metadata-Version: 2.4\nName: {product}\nVersion: {ver}\nSummary: {summary}\n'
            'Home-page: https://github.com/QudsLab/NextSSL\nAuthor: QudsLab\nLicense-Expression: Apache-2.0\n'
            'License-File: LICENSE\nProject-URL: Repository, https://github.com/QudsLab/NextSSL\n'
            'Keywords: cryptography,post-quantum,pqc,tls,kem,signature\n'
            'Classifier: Development Status :: 2 - Pre-Alpha\nClassifier: Intended Audience :: Developers\n'
            'Classifier: Programming Language :: Python :: 3\nClassifier: Topic :: Security :: Cryptography\n'
            'Requires-Python: >=3.9\nDescription-Content-Type: text/markdown\n\n' + readme)
    tag = f'py3-none-{WHEEL_TAGS[platform]}'
    files[f'{dist_info}/METADATA'] = meta.encode()
    files[f'{dist_info}/WHEEL'] = (f'Wheel-Version: 1.0\nGenerator: NextSSL tools/product_pkg.py\n'
                                   f'Root-Is-Purelib: false\nTag: {tag}\n').encode()
    files[f'{dist_info}/licenses/LICENSE'] = license_text
    for k, v in lic.items():
        files[f'{dist_info}/licenses/{k}'] = v
    record = io.StringIO()
    w = csv.writer(record, lineterminator='\n')
    for k, v in files.items():
        w.writerow(_record_line(k, v))
    w.writerow([f'{dist_info}/RECORD', '', ''])
    files[f'{dist_info}/RECORD'] = record.getvalue().encode()
    out.mkdir(parents=True, exist_ok=True)
    whl = out / f'{product}-{ver}-{tag}.whl'
    with zipfile.ZipFile(whl, 'w', zipfile.ZIP_DEFLATED) as z:
        for k, v in files.items():
            info = zipfile.ZipInfo(k, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, v)
    print(f'product_pkg: {whl.name} ({whl.stat().st_size:,} bytes)')
    return whl


def check_wheel(whl):
    """Loads the library inside the wheel from a temporary unpacked copy and runs three round trips."""
    import tempfile
    product = whl.name.split('-')[0]
    work = ROOT / 'target' / 'product-check'  # not the system temp dir (C:); a loaded DLL stays locked
    work.mkdir(parents=True, exist_ok=True)
    d = tempfile.mkdtemp(dir=work)
    if True:
        with zipfile.ZipFile(whl) as z:
            z.extractall(d)
        sys.path.insert(0, d)
        mod = __import__(product)
        n = len(mod.algorithms())
        h = mod.hash('sha3-512', b'abc').hex()
        if not h.startswith('b751850b1a57168a'):
            sys.exit(f'product_pkg: {product} sha3-512("abc") = {h}')
        pk, sk = mod.call('kem_keygen', 'ml-kem-1024', None)
        ct, ss = mod.call('kem_encaps', 'ml-kem-1024', None, pk)
        if mod.call('kem_decaps', 'ml-kem-1024', None, sk, ct)[0] != ss:
            sys.exit(f'product_pkg: {product} ML-KEM-1024 round trip failed')
        # The named functions (_easy.py), including the prepared signer.
        pk, sk = mod.kem_keygen('ml-kem-1024')
        ct, ss = mod.kem_encaps('ml-kem-1024', pk)
        vk, sk2 = mod.sign_keygen('ml-dsa-87')
        with mod.Signer('ml-dsa-87', sk2) as signer:
            sig = signer.sign(b'message')
        key, nonce = mod.random(32), mod.random(12)
        ok = (mod.kem_decaps('ml-kem-1024', sk, ct) == ss and mod.verify('ml-dsa-87', vk, b'message', sig)
              and not mod.verify('ml-dsa-87', vk, b'messagf', sig)
              and mod.decrypt('aes-256-gcm', key, nonce, mod.encrypt('aes-256-gcm', key, nonce, b'pt', b'a'), b'a') == b'pt'
              and len(mod.mac('hmac-sha512', key, b'data')) == 64
              and mod.hash_label(b'abc') == 'nxh1:sha3-512:' + h and mod.hash_label_verify('nxh1:sha3-512:' + h, b'abc')
              and not mod.hash_label_verify('nxh1:sha3-512:' + h, b'abd'))
        if not ok:
            sys.exit(f'product_pkg: {product} named functions failed')
        print(f'product_pkg: {whl.name}: {n} algorithms, sha3-512, ML-KEM-1024 and the named functions ok')
        sys.path.pop(0)


def main():
    a = sys.argv[1:]
    if a == ['version']:
        print(version())
    elif len(a) == 3 and a[0] == 'archive' and a[1] in PRODUCTS:
        archive(a[1], a[2])
    elif len(a) == 3 and a[0] == 'wheels':
        archives = sorted(pathlib.Path(a[1]).glob('*ssl-*.tar.gz'))
        archives = [x for x in archives if x.name.startswith(tuple(PRODUCTS))]
        if not archives:
            sys.exit(f'product_pkg: no product archives in {a[1]}')
        for x in archives:
            wheel(x, pathlib.Path(a[2]))
    elif len(a) == 2 and a[0] == 'check-wheel':
        check_wheel(pathlib.Path(a[1]))
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
