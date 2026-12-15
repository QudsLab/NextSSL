#!/usr/bin/env python3
"""Checks the CommonSSL / TinySSL release archives in DIST through their C ABI (ctypes), on the platform that
built them: the library loads, lists exactly the algorithms of ALGORITHMS.txt, and completes a TLS 1.3 handshake
with application data for every profile it supports, while refusing the profiles it does not.

    python3 tools/product_check.py DIST
"""
import ctypes
import io
import json
import pathlib
import platform
import re
import sys
import tarfile
import shutil
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / 'crates/nextssl-tls/tests/data'
ERR_UNSUPPORTED = 12
# product -> (profile, CA, server certificate number, expected to work)
CASES = {
    'tinyssl': [('tinyssl', 'ca87.pem', 87, True), ('commonssl', 'ca65.pem', 65, False)],
    'commonssl': [('commonssl', 'ca65.pem', 65, True), ('commonssl-strict', 'ca87.pem', 87, True)],
}


class In(ctypes.Structure):
    _fields_ = [('ptr', ctypes.c_void_p), ('len', ctypes.c_size_t)]


class Out(ctypes.Structure):
    _fields_ = [('ptr', ctypes.c_void_p), ('cap', ctypes.c_size_t), ('len', ctypes.c_size_t)]


class Lib:
    def __init__(self, path):
        self.L = ctypes.CDLL(str(path))
        self.keep = []

    def inp(self, b):
        buf = ctypes.create_string_buffer(b, len(b))
        self.keep.append(buf)
        return ctypes.byref(In(ctypes.cast(buf, ctypes.c_void_p), len(b)))

    def out(self, fn, *args, cap=1 << 22):
        buf = ctypes.create_string_buffer(cap)
        o = Out(ctypes.cast(buf, ctypes.c_void_p), cap, 0)
        rc = getattr(self.L, fn)(*args, ctypes.byref(o))
        return rc, buf.raw[:o.len]

    def handshake(self, profile, ca, n):
        L, u64 = self.L, ctypes.c_uint64
        cc, sc = u64(), u64()
        rc = L.nextssl_tls_client_config_new(profile.encode(), self.inp((DATA / ca).read_bytes()), ctypes.byref(cc))
        if rc:
            return rc, 'client config'
        rc = L.nextssl_tls_server_config_new(profile.encode(), self.inp((DATA / f'server{n}.pem').read_bytes()),
                                             self.inp((DATA / f'server{n}.key').read_bytes()), ctypes.byref(sc))
        if rc:
            return rc, 'server config'
        c, s = u64(), u64()
        for rc in (L.nextssl_tls_connect(cc, b'localhost', ctypes.byref(c)), L.nextssl_tls_accept(sc, ctypes.byref(s))):
            if rc:
                return rc, 'connect/accept'
        w = ctypes.c_size_t()
        if L.nextssl_tls_write(c, self.inp(b'ping'), ctypes.byref(w)):
            return -1, 'write'
        for _ in range(10):
            for a, b in ((c, s), (s, c)):
                rc, data = self.out('nextssl_tls_pull', a, cap=1 << 16)
                while data:
                    k = ctypes.c_size_t()
                    rc = L.nextssl_tls_push(b, self.inp(data), ctypes.byref(k))
                    if rc:
                        return rc, 'push: ' + self.out('nextssl_tls_info_json', b)[1].decode()
                    data = data[k.value:]
        rc, got = self.out('nextssl_tls_read', s, cap=1 << 16)
        info = json.loads(self.out('nextssl_tls_info_json', c)[1])
        for h in (c, s):
            L.nextssl_tls_free(h)
        for h in (cc, sc):
            L.nextssl_tls_config_free(h)
        if got != b'ping' or info.get('version') != 'TLSv1_3':
            return -1, f'read {got!r}, {info}'
        return 0, f"{info['suite']} {info['group']}"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    archives = sorted(p for p in pathlib.Path(sys.argv[1]).glob('*.tar.gz')
                      if re.match(r'(tinyssl|commonssl)-', p.name))
    if not archives:
        sys.exit('product_check: no product archives')
    bad = 0
    for arch in archives:
        product = arch.name.split('-')[0]
        # under target/ (never the system temp dir: Windows keeps a loaded DLL locked, and C: is off limits)
        work = ROOT / 'target' / 'product-check'
        work.mkdir(parents=True, exist_ok=True)
        d = tempfile.mkdtemp(dir=work)
        with tarfile.open(arch) as t:
            t.extractall(d, filter='data')
            top = next(pathlib.Path(d).iterdir())
            lib = next(p for p in (top / 'lib').iterdir() if p.suffix in ('.so', '.dylib', '.dll'))
            want = (top / 'ALGORITHMS.txt').read_text(encoding='utf-8').split()
            L = Lib(lib)
            rc, js = L.out('nextssl_algorithms_json', None)
            got = sorted(a['id'] for a in json.loads(js)['algorithms']) if rc == 0 else []
            if got != sorted(want):
                print(f'{arch.name}: algorithms differ: missing {sorted(set(want) - set(got))[:5]}, '
                      f'extra {sorted(set(got) - set(want))[:5]}'); bad += 1
            else:
                print(f'{arch.name}: {lib.name} {lib.stat().st_size:,} bytes, {len(got)} algorithms')
            for profile, ca, n, ok in CASES[product]:
                rc, what = L.handshake(profile, ca, n)
                if ok and rc == 0:
                    print(f'  tls {profile}: {what}')
                elif not ok and rc == ERR_UNSUPPORTED:
                    print(f'  tls {profile}: refused (not in {product}), as expected')
                else:
                    print(f'  tls {profile}: FAILED rc={rc} at {what}'); bad += 1
            del L
        shutil.rmtree(d, ignore_errors=True)
    print('product_check:', 'FAIL' if bad else 'ok', f'({platform.system()} {platform.machine()})')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
