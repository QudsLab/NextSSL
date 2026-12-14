"""NextSSL (CommonSSL core ids) vs `openssl speed` on this machine.

  python tools/bench/run.py [--out DIR] [--skip-build]

Builds tools/bench in release (target dir under D:/Dev/nextssl-cache/bench-target), runs it,
runs the matching `openssl speed` commands, and writes DIR/bench.md and DIR/bench.json.
Bulk numbers are MB/s over calls (key set once with with_key, as `openssl speed` does) of 16, 256, 1024, 16384 and 4194304 bytes (op bulk16, bulk256, bulk1024, bulk4194304,
bulk = 16 KiB); public-key numbers are operations/s. `--only id1,id2` limits both sides to those ids.
"""
import json, os, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BULK = {  # our id -> openssl speed args
    'sha384': ['-evp', 'sha384'], 'sha512': ['-evp', 'sha512'], 'sha3-384': ['-evp', 'sha3-384'],
    'sha3-512': ['-evp', 'sha3-512'], 'blake2b-512': ['-evp', 'blake2b512'],
    'shake256': ['-evp', 'shake256'],
    'hmac-sha256': ['-hmac', 'sha256'], 'hmac-sha512': ['-hmac', 'sha512'],
    'hmac-sha3-256': ['-hmac', 'sha3-256'], 'hmac-sha3-384': ['-hmac', 'sha3-384'],
    'hmac-sha3-512': ['-hmac', 'sha3-512'],
    'aes-256-cbc': ['-evp', 'aes-256-cbc'], 'aes-256-ctr': ['-evp', 'aes-256-ctr'],
    'aes-256-cfb': ['-evp', 'aes-256-cfb'], 'aes-256-cfb8': ['-evp', 'aes-256-cfb8'],
    'aes-256-ofb': ['-evp', 'aes-256-ofb'], 'aes-256-xts': ['-evp', 'aes-256-xts'],
    'chacha20': ['-evp', 'chacha20'],
    'aes-256-gcm': ['-evp', 'aes-256-gcm'], 'aes-256-ccm': ['-evp', 'aes-256-ccm'],
    'aes-256-gcm-siv': ['-evp', 'aes-256-gcm-siv'], 'chacha20-poly1305': ['-evp', 'chacha20-poly1305'],
}
# Rows where `openssl speed` measures streaming EVP_EncryptUpdate on one context (apps/speed.c EVP_Update_loop):
# key and IV are set once, no per-message set-up and, for chacha20-poly1305, no Poly1305 key, padding or tag.
# Our bulk calls are whole messages (new nonce, and the tag for AEADs), so at small sizes these OpenSSL figures
# are not like for like. Only GCM, CCM and GCM-SIV (EVP_Update_loop_aead_enc), digests and HMAC are per message.
STREAMING = {'aes-256-cbc', 'aes-256-ctr', 'aes-256-cfb', 'aes-256-cfb8', 'aes-256-ofb', 'aes-256-xts',
             'chacha20', 'chacha20-poly1305'}
PK = {'ml-kem-768': 'ML-KEM-768', 'ml-kem-1024': 'ML-KEM-1024', 'ml-dsa-65': 'ML-DSA-65',
      'ml-dsa-87': 'ML-DSA-87'}
for v in ('sha2', 'shake'):
    for n in ('192s', '192f', '256s', '256f'):
        PK[f'slh-dsa-{v}-{n}'] = f'SLH-DSA-{v.upper()}-{n}'


def ossl(args):
    r = subprocess.run(['openssl', 'speed', '-seconds', '1'] + args, capture_output=True, text=True)
    return r.stdout


def main():
    out = Path(sys.argv[sys.argv.index('--out') + 1]) if '--out' in sys.argv else Path('D:/Dev/nextssl-cache/bench')
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CARGO_TARGET_DIR='D:/Dev/nextssl-cache/bench-target')
    if '--skip-build' not in sys.argv:
        subprocess.run([sys.executable, str(ROOT / 'tools/bench/gen.py')], check=True)
        # same versions as the library: start from the workspace lock (cargo drops unused entries)
        (ROOT / 'tools/bench/Cargo.lock').write_bytes((ROOT / 'Cargo.lock').read_bytes())
        subprocess.run(['cargo', 'build', '--release', '--offline', '--manifest-path',
                        str(ROOT / 'tools/bench/Cargo.toml')], check=True, env=env)
    exe = Path(env['CARGO_TARGET_DIR']) / 'release' / ('nextssl-bench.exe' if os.name == 'nt' else 'nextssl-bench')
    ours = {}
    only = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else []
    bases = {re.sub(r'-(libcrux|aegisc|ring|ossl|asm|sodium)$', '', i) for i in only}  # OpenSSL side of a fast variant
    for line in subprocess.run([str(exe)] + only, capture_output=True, text=True, check=True).stdout.splitlines():
        d = json.loads(line)
        ours[(d['id'], d['op'])] = d['value']
    theirs = {}
    for i, a in BULK.items():
        if only and i not in bases:
            continue
        for size in (16, 256, 1024, 16384, 4 << 20):
            m = re.search(r'^\S+\s+([0-9.]+)k\s*$', ossl(['-bytes', str(size)] + a), re.M)
            if m:
                theirs[(i, 'bulk' if size == 16384 else f'bulk{size}')] = float(m.group(1)) * 1000 / 1e6
    for i, n in PK.items():
        if only and i not in bases:
            continue
        txt = ossl([n])
        m = re.search(r'^\s*' + re.escape(n) + r'\s+\S+s\s+\S+s\s+\S+s\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)', txt, re.M)
        if m:
            ops = ('keygen', 'encaps', 'decaps') if 'KEM' in n else ('keygen', 'sign', 'verify')
            for op, v in zip(ops, m.groups()):
                theirs[(i, op)] = float(v)
    rows = []
    for (i, op), v in sorted(ours.items()):
        base = re.sub(r'-(libcrux|aegisc|ring|ossl|asm|sodium)$', '', i)
        t = theirs.get((base, op))
        rows.append({'id': i, 'op': op, 'nextssl': v, 'openssl': t,
                     'ratio': round(v / t, 2) if t else None,
                     'openssl_streaming': base in STREAMING and op.startswith('bulk'),
                     'unit': 'MB/s' if op.startswith('bulk') else 'ops/s'})
    (out / 'bench.json').write_text(json.dumps(rows, indent=1), encoding='utf-8')
    ver = subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip()
    md = [f'# NextSSL vs {ver} (this machine)', '',
          '(s) = OpenSSL figure is streaming EVP_EncryptUpdate on one context (no per-message nonce set-up or tag);'
          ' ours are whole messages, so small sizes are not like for like.', '',
          '| id | op | NextSSL | OpenSSL | NextSSL / OpenSSL |', '|---|---|---:|---:|---:|']
    for r in rows:
        md.append(f"| {r['id']} | {r['op']} | {r['nextssl']:.1f} {r['unit']} | "
                  + (f"{r['openssl']:.1f}" if r['openssl'] else '—') + ' | '
                  + (f"{r['ratio']:.2f}x" if r['ratio'] else 'no OpenSSL equivalent')
                  + (' (s)' if r['openssl_streaming'] and r['ratio'] else '') + ' |')
    (out / 'bench.md').write_text('\n'.join(md) + '\n', encoding='utf-8')
    faster = sum(1 for r in rows if r['ratio'] and r['ratio'] >= 1)
    compared = sum(1 for r in rows if r['ratio'])
    print(f'{len(rows)} measurements, {compared} with an OpenSSL equivalent, NextSSL faster in {faster}')
    print((out / 'bench.md').read_text(encoding='utf-8'))


if __name__ == '__main__':
    main()
