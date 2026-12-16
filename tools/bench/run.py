"""NextSSL (CommonSSL core ids) vs `openssl speed` on this machine.

  python tools/bench/run.py [--out DIR] [--skip-build] [--publish]
  python tools/bench/run.py --merge DIR1,DIR2,DIR3 --publish    # the median of several runs, per side

--publish also writes docs/bench.json (machine, method, rows), which tools/readme_build.py turns into
docs/bench.md, docs/WHY_FASTER.md and the speed charts of README.md (tools/speed_chart.py).

Builds tools/bench in release (target dir under D:/Dev/nextssl-cache/bench-target), runs it,
runs the matching `openssl speed` commands, and writes DIR/bench.md and DIR/bench.json.
Bulk numbers are MB/s over calls (key set once with with_key, as `openssl speed` does) of 16, 256, 1024, 16384 and 4194304 bytes (op bulk16, bulk256, bulk1024, bulk4194304,
bulk = 16 KiB); public-key numbers are operations/s. `--only id1,id2` limits both sides to those ids.
"""
import json, os, re, statistics, subprocess, sys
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
# How `openssl speed` measures (apps/speed.c, OpenSSL 3.5.6), and how tools/bench matches it (owner rule
# 2026-12-15: a speed claim needs the exact same measurement):
# - digests: EVP_Digest one-shot per message; SHAKE: init + update + 64-byte squeeze. Ours: the same.
# - HMAC: key set once (EVP_MAC_init with a NULL key), update + final per message. Ours: with_key once.
# - GCM, CCM, GCM-SIV (EVP_Update_loop_aead_enc): key AND IV set again for every message, in place, tag
#   computed, no AAD. Ours: with_key + seal_in_place per message (bench rekeys()), no AAD.
# - signatures: a 32-byte message. Ours: the same.
# - ECDH: EVP_PKEY_derive with both keys set once. Ours: agree() with both keys at hand.
# - threads: `openssl speed` uses one. Ours too: run.py sets RAYON_NUM_THREADS=1, so the variants that split large
#   inputs over cores (from 1 MiB) run on one thread here.
# - STREAMING rows below (EVP_Update_loop): one context, key and IV set once, EVP_EncryptUpdate only, so no
#   per-message IV set-up and, for chacha20-poly1305, no Poly1305 key and no tag. We have no streaming cipher
#   API, so ours are whole messages (new IV, and the tag): ours do MORE work, the ratio can only be against
#   us (a win there is a real win). Such rows are marked (s). Ciphers with a streaming form
#   (StreamKeyed::stream / BlockModeKeyed::stream: one stream, key and IV set once, update per call) are
#   measured that way, the same method as OpenSSL's, and carry no mark.
STREAMING = {'aes-256-cbc', 'aes-256-ctr', 'aes-256-cfb', 'aes-256-cfb8', 'aes-256-ofb', 'aes-256-xts',
             'chacha20', 'chacha20-poly1305'}
PK = {'ml-kem-768': 'ML-KEM-768', 'ml-kem-1024': 'ML-KEM-1024', 'ml-dsa-65': 'ML-DSA-65',
      'ml-dsa-87': 'ML-DSA-87'}
for v in ('sha2', 'shake'):
    for n in ('192s', '192f', '256s', '256f'):
        PK[f'slh-dsa-{v}-{n}'] = f'SLH-DSA-{v.upper()}-{n}'

EC = {'x25519': 'ecdhx25519', 'x448': 'ecdhx448', 'ed25519': 'ed25519', 'ed448': 'ed448', 'ecdh-p256': 'ecdhp256',
      'ecdh-p384': 'ecdhp384', 'ecdh-p521': 'ecdhp521', 'ecdsa-p256': 'ecdsap256', 'ecdsa-p384': 'ecdsap384',
      'ecdsa-p521': 'ecdsap521'}


def ossl(args):
    r = subprocess.run(['openssl', 'speed', '-seconds', '1'] + args, capture_output=True, text=True)
    return r.stdout


def merge(dirs):
    """One row per (id, op): the median of each side over the runs that have it."""
    runs = {}
    for d in dirs:
        for r in json.loads((Path(d) / 'bench.json').read_text(encoding='utf-8')):
            runs.setdefault((r['id'], r['op']), []).append(r)
    rows = []
    for _, rs in sorted(runs.items()):
        r = dict(rs[0], nextssl=statistics.median(x['nextssl'] for x in rs), runs=len(rs))
        them = [x['openssl'] for x in rs if x['openssl']]
        r['openssl'] = statistics.median(them) if them else None
        r['ratio'] = round(r['nextssl'] / r['openssl'], 2) if them else None
        rows.append(r)
    return rows


def main():
    if '--merge' in sys.argv:
        rows = merge(sys.argv[sys.argv.index('--merge') + 1].split(','))
        ver = subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip()
        if '--publish' in sys.argv:
            publish(rows, ver)
        return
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
    ours, streamed = {}, set()
    only = sys.argv[sys.argv.index('--only') + 1].split(',') if '--only' in sys.argv else []
    bases = {re.sub(r'-(libcrux|aegisc|ring|ossl|asm|sodium|s2n|native|linux|avx2|graviola)$', '', i) for i in only}  # OpenSSL side of a fast variant
    for line in subprocess.run([str(exe)] + only, capture_output=True, text=True, check=True,
                               env=dict(os.environ, RAYON_NUM_THREADS='1')).stdout.splitlines():
        d = json.loads(line)
        ours[(d['id'], d['op'])] = d['value']
        if d.get('streamed'):
            streamed.add((d['id'], d['op']))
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
    for i, a in EC.items():
        if only and i not in bases:
            continue
        m = re.search(r'^\s*\d+ bits \w+ \([^)]*\)\s+(.*)$', ossl([a]), re.M)
        if m:
            nums = [x for x in m.group(1).split() if not x.endswith('s')]
            for op, v in zip(('derive',) if len(nums) == 1 else ('sign', 'verify'), nums):
                theirs[(i, op)] = float(v)
    rows = []
    for (i, op), v in sorted(ours.items()):
        base = re.sub(r'-(libcrux|aegisc|ring|ossl|asm|sodium|s2n|native|linux|avx2|graviola)$', '', i)
        t = theirs.get((base, op))
        rows.append({'id': i, 'op': op, 'nextssl': v, 'openssl': t,
                     'ratio': round(v / t, 2) if t else None,
                     # (s): OpenSSL streams there and ours could not (no streaming form), so the methods differ
                     'openssl_streaming': base in STREAMING and op.startswith('bulk') and (i, op) not in streamed,
                     'unit': 'MB/s' if op.startswith('bulk') else 'ops/s'})
    (out / 'bench.json').write_text(json.dumps(rows, indent=1), encoding='utf-8')
    ver = subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip()
    md = [f'# NextSSL vs {ver} (this machine)', '',
          'Measured as `openssl speed` measures (tools/bench/run.py header): same sizes, same per-message work.'
          ' (s) = OpenSSL streams on one context (no per-message IV, no tag); ours are whole messages, so ours do'
          ' more work there and the ratio is a lower bound for us.', '',
          '| id | op | NextSSL | OpenSSL | NextSSL / OpenSSL |', '|---|---|---:|---:|---:|']
    for r in rows:
        md.append(f"| {r['id']} | {r['op']} | {r['nextssl']:.1f} {r['unit']} | "
                  + (f"{r['openssl']:.1f}" if r['openssl'] else '—') + ' | '
                  + (f"{r['ratio']:.2f}x" if r['ratio'] else 'no OpenSSL equivalent')
                  + (' (s)' if r['openssl_streaming'] and r['ratio'] else '') + ' |')
    (out / 'bench.md').write_text('\n'.join(md) + '\n', encoding='utf-8')
    faster = sum(1 for r in rows if r['ratio'] and r['ratio'] >= 1)  # (s) rows: ours do more work
    compared = sum(1 for r in rows if r['ratio'])
    print(f'{len(rows)} measurements, {compared} with an OpenSSL equivalent, NextSSL faster in {faster}')
    print((out / 'bench.md').read_text(encoding='utf-8'))
    if '--publish' in sys.argv:
        publish(rows, ver)


def cpu_name():
    if sys.platform == 'win32':
        r = subprocess.run(['powershell', '-NoProfile', '-Command',
                            '(Get-CimInstance Win32_Processor | Select-Object -First 1).Name'],
                           capture_output=True, text=True)
        return r.stdout.strip() or 'unknown CPU'
    for line in open('/proc/cpuinfo', encoding='utf-8'):
        if line.startswith('model name'):
            return line.split(':', 1)[1].strip()
    return 'unknown CPU'


def publish(rows, ver):
    doc = {'machine': f'{cpu_name()}, {dict(win32="Windows", linux="Linux", darwin="macOS").get(sys.platform, sys.platform)}, ' + re.sub(r' \(Library.*', '', ver),
           'method': 'Bulk: MB/s over 16 KiB messages with the key set once, AEADs re-keyed per message as '
                     '`openssl speed` does; public key: operations per second, 32-byte messages for signatures. One thread on both sides. Each value is the median of its runs.',
           'rows': rows}
    (ROOT / 'docs' / 'bench.json').write_text(json.dumps(doc, indent=1) + '\n', encoding='utf-8')
    print('wrote docs/bench.json')


if __name__ == '__main__':
    main()
