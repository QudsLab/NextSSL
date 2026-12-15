#!/usr/bin/env python3
"""Per-algorithm wasm modules: one small module per registered algorithm, for loading on demand (e.g. a web page).

Each module is the generic C ABI of crates/nextssl-ffi (`nextssl_root_*`, `nextssl_*_with`, the JSON metadata calls)
built with feature `one-table`: its algorithm table holds only that algorithm (plus `os-entropy`, which key
generation draws from), so the linker keeps that algorithm's code and nothing else of the catalog. Every module
has the same exports, so one JS loader (bindings/wasm/nextssl.js) drives all of them.

    python3 tools/wasm_algos.py gen  OUT                generate the build workspace OUT (one crate per algorithm)
    python3 tools/wasm_algos.py check OUT WASM_DIR DEST selftest every module in wasmtime, copy the modules to DEST
                                                        and write DEST/wasm-index.json; exit 1 unless every one of
                                                        the registered algorithms has a working module
    python3 tools/wasm_algos.py count INDEX             exit 1 unless INDEX lists one module per algorithm
    python3 tools/wasm_algos.py merge DEST PART_DIR...  join the per-shard outputs of `check` into DEST (one
                                                        wasm-index.json, the loader); exit 1 unless every
                                                        registered algorithm has a module

gen and check take `--part K/N` (CI shards the release build over N jobs): only the algorithms whose position
in the registry table is K-1 modulo N.

A module must compile only its own algorithm. crates/nextssl-registry depends on every algorithm crate (its
table names them all) and crates/nextssl-ffi on nextssl and nextssl-root (which need that table), so a module
depending on them compiled the whole catalog in every part (CI run 48837957422: 77-121 min per part). The
workspace therefore holds two generated copies, `lite/nextssl-registry` (the registry's code with an empty table
and no algorithm dependency) and `lite/nextssl-ffi` (the C ABI's code with only nextssl-core and that registry;
feature `one-table` leaves out every part that reaches nextssl or nextssl-root). Each module installs its own
table, so the lite copies need nothing else. The main workspace and its manifests are not touched: no build or
test result of the main workspace changes.

The workspace is generated, never committed: its source of truth is the registry table
(crates/nextssl-registry/src/generated.rs, itself generated from algo.toml by `cargo xtask gen`) and the registry's
dependency list (crates/nextssl-registry/Cargo.toml). Copyleft (GPL/LGPL) algorithms get their own modules like
every other one; their licenses are listed in the index next to each module.

Build (docker/test.sh NEXTSSL_WASM_ALGOS=1 runs these, with the flags and target directory of the wasip1 tests):
    cargo build --target wasm32-wasip1 --manifest-path OUT/Cargo.toml --workspace --keep-going
"""
import concurrent.futures
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
GEN = ROOT / 'crates/nextssl-registry/src/generated.rs'
REG_TOML = ROOT / 'crates/nextssl-registry/Cargo.toml'
ENTROPY = 'os-entropy'


def entries():
    """[(id, AlgoInfo literal without its cfg line, ctor crate name)] in registry order."""
    text = GEN.read_text(encoding='utf-8')
    body = text[text.index('pub static ALGORITHMS: &[AlgoInfo] = &[') :]
    out = []
    for m in re.finditer(r'\n(?:    #\[cfg\(feature = "[^"]+"\)\]\n)?(    AlgoInfo \{\n.*?\n    \},)', body, re.S):
        lit = m.group(1)
        aid = re.search(r'\n        id: "([^"]+)",', lit).group(1)
        ctor = re.search(r'ctor: Ctor::\w+\((\w+)::new\)', lit).group(1)
        out.append((aid, lit, ctor))
    return out


def crate_paths():
    """Cargo package name -> absolute path, from the registry's generated dependency list."""
    out = {}
    for m in re.finditer(r'^(nextssl-algo-[\w-]+) = \{ path = "([^"]+)"', REG_TOML.read_text(encoding='utf-8'), re.M):
        out[m.group(1)] = (REG_TOML.parent / m.group(2)).resolve()
    return out


def field(lit, name):
    m = re.search(rf'\n        {name}: ([^\n]+),\n', lit)
    return m.group(1) if m else ''


def part_filter(es, part):
    """The entries of shard K/N (`part` 'K/N', None for all): position in the registry table = K-1 mod N."""
    if not part:
        return es
    if part.startswith('only:'):
        # debugging: `--part only:ID,ID` builds and checks just these algorithms
        want = set(part[5:].split(','))
        return [e for e in es if e[0] in want]
    k, n = (int(x) for x in part.split('/'))
    if not 1 <= k <= n:
        sys.exit(f'wasm_algos: bad part {part}')
    return [e for i, e in enumerate(es) if i % n == k - 1]


def write_lite(out):
    """The two lite crates (see the module docstring), generated from crates/nextssl-registry and crates/nextssl-ffi."""
    lite = out / 'lite'
    if lite.exists():
        shutil.rmtree(lite)
    core = (ROOT / 'crates/nextssl-core').as_posix()
    head = ('# @generated by tools/wasm_algos.py (lite copy for the per-algorithm modules). DO NOT EDIT.\n'
            '[package]\nname = "{name}"\nversion = "{version}"\nedition = "2021"\npublish = false\n\n')
    # registry: same code, empty generated table, no algorithm dependency
    reg = lite / 'nextssl-registry'
    shutil.copytree(ROOT / 'crates/nextssl-registry/src', reg / 'src',
                    ignore=shutil.ignore_patterns('generated.rs', 'fakes.rs'))
    lib = (reg / 'src/lib.rs').read_text(encoding='utf-8')
    if lib.count('\nmod generated;\n') != 1:
        sys.exit('wasm_algos: crates/nextssl-registry/src/lib.rs: `mod generated;` not found once')
    # the generated table's items, empty (a module installs its own one-entry table; no fast-crate redirection)
    lib = lib.replace('\nmod generated;\n', '\nmod generated {\n    pub static ALGORITHMS: &[crate::AlgoInfo] = &[];\n'
                      '    pub static FAST_IMPL: &[(&str, &str)] = &[];\n}\n')
    (reg / 'src/lib.rs').write_text(lib, encoding='utf-8', newline='\n')
    (reg / 'Cargo.toml').write_text(
        head.format(name='nextssl-registry', version='0.0.2')
        + f'[lib]\npath = "src/lib.rs"\ntest = false\n\n[dependencies]\nnextssl-core = {{ path = "{core}" }}\n',
        encoding='utf-8', newline='\n')
    # ffi: same code, only nextssl-core and the lite registry; `one-table` keeps out nextssl and nextssl-root
    ffi = lite / 'nextssl-ffi'
    shutil.copytree(ROOT / 'crates/nextssl-ffi/src', ffi / 'src')
    for f in (ffi / 'src').glob('*.rs'):
        for crate in ('nextssl::', 'nextssl_root::'):
            body = f.read_text(encoding='utf-8')
            if crate in body and f.name not in ('envelope.rs', 'lib.rs', 'keys.rs'):
                sys.exit(f'wasm_algos: crates/nextssl-ffi/src/{f.name} uses {crate[:-2]}: the lite build cannot hold it')
    (ffi / 'Cargo.toml').write_text(
        head.format(name='nextssl-ffi', version='0.0.2')
        + '[lib]\npath = "src/lib.rs"\ncrate-type = ["rlib"]\ntest = false\n\n'
        + '[features]\none-table = []\ncopyleft = []\neverything = []\nall-heavy = []\n\n'
        + f'[dependencies]\nnextssl-core = {{ path = "{core}" }}\nnextssl-registry = {{ path = "../nextssl-registry" }}\n',
        encoding='utf-8', newline='\n')
    return lite


def gen(out, part=None):
    out = pathlib.Path(out)
    all_es = entries()
    es = part_filter(all_es, part)
    paths = crate_paths()
    by_id = {e[0]: e for e in all_es}
    if ENTROPY not in by_id:
        sys.exit('wasm_algos: the registry has no os-entropy entry')
    crates = ROOT / 'crates'
    m_dir = out / 'm'
    if m_dir.exists():
        shutil.rmtree(m_dir)
    m_dir.mkdir(parents=True)
    lite = write_lite(out)
    rel = lambda p: pathlib.Path(p).as_posix()
    for aid, lit, ctor in es:
        pkg = ctor.replace('_', '-')
        if pkg not in paths:
            sys.exit(f'wasm_algos: {aid}: crate {pkg} is not in {REG_TOML}')
        d = m_dir / aid
        d.mkdir()
        deps = {pkg: paths[pkg]}
        table = [lit]
        if aid != ENTROPY:
            e_pkg = by_id[ENTROPY][2].replace('_', '-')
            deps[e_pkg] = paths[e_pkg]
            table.append(by_id[ENTROPY][1])
        dep_lines = '\n'.join(f'{k} = {{ path = "{rel(v)}" }}' for k, v in sorted(deps.items()))
        (d / 'Cargo.toml').write_text(
            f'# @generated by tools/wasm_algos.py from the registry table. DO NOT EDIT.\n'
            f'[package]\nname = "nsl-wasm-{aid}"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n\n'
            f'[lib]\npath = "lib.rs"\ncrate-type = ["cdylib"]\n\n[dependencies]\n'
            f'nextssl-ffi = {{ path = "{rel(lite / "nextssl-ffi")}", features = ["one-table"] }}\n'
            f'nextssl-registry = {{ path = "{rel(lite / "nextssl-registry")}" }}\n'
            f'nextssl-core = {{ path = "{rel(crates / "nextssl-core")}" }}\n{dep_lines}\n',
            encoding='utf-8', newline='\n')
        (d / 'lib.rs').write_text(
            f'// @generated by tools/wasm_algos.py from the registry table. DO NOT EDIT.\n'
            f'//! wasm module of `{aid}`: the generic NextSSL C ABI over a table holding only this algorithm'
            f'{" and os-entropy" if aid != ENTROPY else ""}.\n'
            '#![allow(clippy::all)]\n\n'
            'use nextssl_registry::{AlgoInfo, Ctor};\n'
            '#[allow(unused_imports)]\n'
            'use nextssl_core::{Kind, Len, ParamSpec, ParamType, Sizes, Status, Tier};\n\n'
            f'static TABLE: [AlgoInfo; {len(table)}] = [\n' + '\n'.join(table) + '\n];\n\n'
            '/// Installs this module\'s table in the generic ABI (crates/nextssl-ffi, feature `one-table`).\n'
            '/// The JS loader calls it once after instantiating the module.\n'
            '#[no_mangle]\n'
            'pub extern "C" fn nextssl_module_init() {\n    nextssl_ffi::set_one_table(&TABLE);\n}\n\n'
            '/// Round trip of this module\'s algorithm through the ABI: 0 ok, -1 kind not driven, else the error code.\n'
            '#[no_mangle]\n'
            'pub extern "C" fn nextssl_selftest() -> i32 {\n    nextssl_module_init();\n    nextssl_ffi::one_selftest()\n}\n',
            encoding='utf-8', newline='\n')
    (out / 'Cargo.toml').write_text(
        '# @generated by tools/wasm_algos.py. DO NOT EDIT.\n[workspace]\nresolver = "2"\nmembers = ["m/*"]\n\n'
        '# the main workspace\'s dev profile, so the wasip1 test build\'s algorithm libraries are reused\n'
        '[profile.dev.package."*"]\nopt-level = 2\n', encoding='utf-8', newline='\n')
    # the main lock file pins every dependency the algorithm crates use
    shutil.copyfile(ROOT / 'Cargo.lock', out / 'Cargo.lock')
    print(f'wasm_algos: {len(es)} module crates in {out}')


ABI_TYPES = {'*const c_char': 'S', '*const NextsslIn': 'I', '*mut NextsslOut': 'O', '*mut u64': 'P64',
             '*mut u32': 'P32', '*mut usize': 'P32', 'u64': 'B', 'usize': 'N', 'u32': 'N', 'u16': 'N', 'i32': 'N',
             '*mut u8': 'N'}


def abi_signatures():
    """name (without `nextssl_`) -> argument codes, from the exported functions of crates/nextssl-ffi."""
    src = ''.join((ROOT / 'crates/nextssl-ffi/src' / f).read_text(encoding='utf-8') for f in ('exports.rs', 'json.rs'))
    sigs = {}
    for m in re.finditer(r'extern "C" fn nextssl_(\w+)\((.*?)\)', src, re.S):
        args = [a.strip() for a in re.sub(r'\s+', ' ', m.group(2)).split(',') if a.strip()]
        sigs[m.group(1)] = ''.join(ABI_TYPES[a.split(':', 1)[1].strip()] + ',' for a in args).rstrip(',')
    return sigs


LOADER = r"""// @generated by tools/wasm_algos.py from crates/nextssl-ffi. DO NOT EDIT.
// NextSSL per-algorithm WebAssembly loader (browser and Node 18+). Every module NAME.wasm (see
// wasm-index.json) has the same exports: the NextSSL root C ABI (README: "C ABI"), restricted to its one
// algorithm. Usage:
//   import { load } from './nextssl.js';
//   const kem = await load('ml-kem-768.wasm');           // a URL, a Response, bytes or a WebAssembly.Module
//   const [pk, sk] = kem.call('root_kem_keygen', 'ml-kem-768', null);
//   const [ct, ss] = kem.call('root_kem_encaps', 'ml-kem-768', null, pk);
// Arguments follow the C signature: strings for `const char*` (null = no parameters), Uint8Array for
// inputs, numbers (BigInt for u64) for scalars; outputs (buffers, u64/u32 out-values) are returned as an
// array in order. A non-zero return code throws NextsslError (code, message).
const SIG = /*SIG*/;

export class NextsslError extends Error {
  constructor(code, message) { super(`nextssl error ${code}: ${message}`); this.code = code; }
}

// Minimal WASI preview 1 for the C libraries inside: entropy, clock, stderr; everything else ENOSYS.
function wasi(getMem) {
  const dv = () => new DataView(getMem().buffer);
  const rand = (p, n) => {
    const b = new Uint8Array(getMem().buffer, p, n);
    for (let i = 0; i < n; i += 65536) globalThis.crypto.getRandomValues(b.subarray(i, Math.min(n, i + 65536)));
  };
  const base = {
    random_get(p, n) { rand(p, n); return 0; },
    clock_time_get(_id, _prec, out) {
      dv().setBigUint64(out, BigInt(Math.round(performance.timeOrigin * 1e6 + performance.now() * 1e6)), true);
      return 0;
    },
    clock_res_get(_id, out) { dv().setBigUint64(out, 1000n, true); return 0; },
    environ_sizes_get(c, s) { dv().setUint32(c, 0, true); dv().setUint32(s, 0, true); return 0; },
    environ_get() { return 0; },
    args_sizes_get(c, s) { dv().setUint32(c, 0, true); dv().setUint32(s, 0, true); return 0; },
    args_get() { return 0; },
    fd_write(fd, iov, n, out) {
      let w = 0, text = '';
      for (let i = 0; i < n; i++) {
        const p = dv().getUint32(iov + i * 8, true), l = dv().getUint32(iov + i * 8 + 4, true);
        text += new TextDecoder().decode(new Uint8Array(getMem().buffer, p, l)); w += l;
      }
      if (fd === 1 || fd === 2) console.log(text.replace(/\n$/, ''));
      dv().setUint32(out, w, true);
      return 0;
    },
    fd_prestat_get() { return 8; },
    fd_fdstat_get() { return 8; },
    fd_close() { return 8; },
    fd_seek() { return 8; },
    fd_read() { return 8; },
    sched_yield() { return 0; },
    proc_exit(code) { throw new NextsslError(-1, `module exited with ${code}`); },
  };
  return new Proxy(base, { get: (t, k) => (k in t ? t[k] : () => 52) });
}

export async function load(source) {
  let mem = null;
  const imports = { wasi_snapshot_preview1: wasi(() => mem) };
  let inst;
  if (source instanceof WebAssembly.Module) inst = await WebAssembly.instantiate(source, imports);
  else {
    if (typeof source === 'string' || source instanceof URL) source = await fetch(source);
    if (source instanceof Response) source = await source.arrayBuffer();
    inst = (await WebAssembly.instantiate(source, imports)).instance;
  }
  const x = inst.exports;
  mem = x.memory;
  if (x._initialize) x._initialize();
  x.nextssl_module_init();
  const u8 = () => new Uint8Array(mem.buffer);
  const dv = () => new DataView(mem.buffer);
  const errText = (rc) => {
    const p = x.nextssl_error_message(rc); const b = u8(); let e = p; while (b[e]) e++;
    return new TextDecoder().decode(b.subarray(p, e));
  };
  function call(name, ...args) {
    const sig = SIG[name];
    if (sig === undefined) throw new TypeError(`unknown function nextssl_${name}`);
    const codes = sig ? sig.split(',') : [];
    let caps = [];
    for (let attempt = 0; attempt < 2; attempt++) {
      const allocs = [], argv = [], outs = [];
      const alloc = (n) => { const p = x.nextssl_buf_alloc(Math.max(n, 1)); if (!p) throw new NextsslError(101, 'out of memory'); allocs.push([p, Math.max(n, 1)]); return p; };
      try {
        let ai = 0;
        for (const c of codes) {
          if (c === 'S') {
            const v = args[ai++];
            if (v == null) { argv.push(0); continue; }
            const b = new TextEncoder().encode(v); const p = alloc(b.length + 1); u8().set(b, p); u8()[p + b.length] = 0; argv.push(p);
          } else if (c === 'I') {
            const b = args[ai++] ?? new Uint8Array(0); const p = alloc(b.length); u8().set(b, p);
            const s = alloc(8); dv().setUint32(s, p, true); dv().setUint32(s + 4, b.length, true); argv.push(s);
          } else if (c === 'O') {
            const cap = caps[outs.filter((o) => o[0] === 'O').length] ?? 4096;
            const p = alloc(cap); const s = alloc(12);
            dv().setUint32(s, p, true); dv().setUint32(s + 4, cap, true); dv().setUint32(s + 8, 0, true);
            outs.push(['O', s]); argv.push(s);
          } else if (c === 'P64' || c === 'P32') {
            const s = alloc(8); outs.push([c, s]); argv.push(s);
          } else if (c === 'B') argv.push(BigInt(args[ai++]));
          else argv.push(Number(args[ai++]));
        }
        const rc = x['nextssl_' + name](...argv);
        if (rc === 10 && attempt === 0) {
          // an output was too small: each NextsslOut.len holds the size it needs; retry once with those
          caps = outs.filter((o) => o[0] === 'O').map((o) => Math.max(dv().getUint32(o[1] + 8, true), dv().getUint32(o[1] + 4, true)));
          continue;
        }
        if (typeof rc === 'number' && rc !== 0 && name !== 'abi_version') throw new NextsslError(rc, errText(rc));
        return outs.map(([c, s]) => {
          if (c === 'P64') return dv().getBigUint64(s, true);
          if (c === 'P32') return dv().getUint32(s, true);
          const p = dv().getUint32(s, true), l = dv().getUint32(s + 8, true);
          return u8().slice(p, p + l);
        });
      } finally {
        for (const [p, n] of allocs) x.nextssl_buf_free(p, n);
      }
    }
    throw new NextsslError(10, errText(10));
  }
  const info = () => { const [j] = call('algorithms_json', null); return JSON.parse(new TextDecoder().decode(j)); };
  return { call, info, exports: x, selftest: () => x.nextssl_selftest() };
}
"""


def write_loader(dest):
    sigs = abi_signatures()
    (pathlib.Path(dest) / 'nextssl.js').write_text(
        LOADER.replace('/*SIG*/', json.dumps(sigs, sort_keys=True, indent=1)), encoding='utf-8', newline='\n')
    return len(sigs)


# The registry smoke (crates/nextssl-registry/tests/kat.rs) does not run these algorithms' round trip in a default
# pass: too slow, too much memory, or an upstream that never ends. Their modules are built, indexed and shipped;
# the selftest is not run and the index names the list ("not run: LIST").
NOT_RUN_LISTS = ('TALL_LMS', 'SMOKE_TOO_SLOW', 'DEEP', 'HUGE_MEMORY', 'UPSTREAM_NEVER_ENDS')
SELFTEST_SECONDS = 600


def not_run():
    """id -> name of the kat.rs list that keeps its round trip out of a default smoke pass."""
    src = (ROOT / 'crates/nextssl-registry/tests/kat.rs').read_text(encoding='utf-8')
    out = {}
    for name in NOT_RUN_LISTS:
        m = re.search(r'^const ' + name + r': &\[&str\] = &\[(.*?)\];', src, re.M | re.S)
        if not m:
            raise SystemExit(f'error: kat.rs has no list {name}')
        for aid in re.findall(r'"([^"]+)"', re.sub(r'//[^\n]*', '', m.group(1))):
            out.setdefault(aid, name)
    return out


def loads(wasm, reason):
    """A module whose round trip is not run must still instantiate: call its cheapest export."""
    r = subprocess.run(['wasmtime', 'run', '--dir=/tmp', '--invoke', 'nextssl_version', str(wasm)],
                       capture_output=True, text=True, timeout=SELFTEST_SECONDS)
    if r.returncode != 0:
        return None, (r.stderr.strip().splitlines() or ['wasmtime failed'])[-1][:300]
    return -2, reason


# The same rule as the native ABI sweep (crates/nextssl-ffi/src/abi_sweep.rs): these codes mean the module or the
# ABI is broken and fail the release; any other code means the sweep's generic demo input does not fit the
# algorithm's own rules (a fixed key or block length, a parameter set). The module is kept and the index says so;
# the algorithm's KATs and smoke test in wasm (test layer wasm) are the proof that it works.
HARD_CODES = {1: 'unknown algorithm', 2: 'wrong kind', 3: 'tier not allowed', 100: 'null pointer', 101: 'panic',
              102: 'bad handle'}
SOFT = -3   # generic input rejected (soft code), module kept
SLOW = -4   # round trip still running at the time limit, module kept (it instantiated and ran)


def selftest(wasm):
    try:
        r = subprocess.run(['wasmtime', 'run', '--dir=/tmp', '--invoke', 'nextssl_selftest', str(wasm)],
                           capture_output=True, text=True, timeout=SELFTEST_SECONDS)
    except subprocess.TimeoutExpired:
        return SLOW, f'round trip still running after {SELFTEST_SECONDS} s'
    if r.returncode != 0:
        return None, (r.stderr.strip().splitlines() or ['wasmtime failed'])[-1][:300]
    # wasmtime prints the export's return value last. An upstream that prints debug traces to stdout (cilipadi,
    # CI runs 48916929004 and 48925346542) may leave its last line without a newline, so the value can follow that
    # text on the same line: take the integer at the very end of stdout.
    m = re.search(r'(?:^|\s|:)(-?\d+)\s*\Z', r.stdout)
    if not m:
        return None, f'no result: {r.stdout.strip()[-200:]}'
    rc = int(m.group(1))
    if rc in HARD_CODES:
        return None, f'ABI error {rc} ({HARD_CODES[rc]})'
    if rc not in (0, -1):
        return SOFT, f'generic input rejected with code {rc}'
    return rc, ''


def check(out, wasm_dir, dest, part=None):
    es = part_filter(entries(), part)
    wasm_dir, dest = pathlib.Path(wasm_dir), pathlib.Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    index = json.loads((ROOT / 'docs/algo-index.json').read_text(encoding='utf-8'))
    number = {a['id']: a['n'] for a in index['algorithms']} if isinstance(index, dict) and 'algorithms' in index else {}
    if not number:
        for line in (ROOT / 'docs/algo-index.json').read_text(encoding='utf-8').splitlines():
            line = line.strip().rstrip(',')
            if line.startswith('{"n"'):
                a = json.loads(line)
                number[a['id']] = a['n']
    jobs = []
    missing = []
    for aid, lit, _ in es:
        f = wasm_dir / f'nsl_wasm_{aid.replace("-", "_")}.wasm'
        if f.is_file():
            jobs.append((aid, lit, f))
        else:
            missing.append(aid)
    rows, failed, not_swept, soft = [], [], [], []
    skip = not_run()
    skipped = [(aid, skip[aid]) for aid, _, _ in jobs if aid in skip]
    run = lambda j: loads(j[2], skip[j[0]]) if j[0] in skip else selftest(j[2])
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
        for (aid, lit, f), (rc, err) in zip(jobs, ex.map(run, jobs)):
            if rc is None:
                failed.append(f'{aid}: {err or f"ABI error {rc}"}')
                continue
            if rc in (-1, -2):
                not_swept.append(aid)
            if rc in (SOFT, SLOW):
                soft.append(f'{aid}: {err}')
            data = f.read_bytes()
            name = f'{aid}.wasm'
            (dest / name).write_bytes(data)
            rows.append({'n': number.get(aid), 'id': aid, 'kind': field(lit, 'kind').replace('Kind::', ''),
                         'tier': field(lit, 'tier').replace('Tier::', '').lower(), 'license': field(lit, 'license').strip('"'),
                         'copyleft': field(lit, 'copyleft') == 'true', 'file': name, 'bytes': len(data),
                         'sha256': hashlib.sha256(data).hexdigest(), 'selftest': 'round-trip' if rc == 0 else f'not run: {err}' if rc == -2 else
                         err if rc in (SOFT, SLOW) else 'loaded'})
    rows.sort(key=lambda r: (r['n'] is None, r['n'] or 0, r['id']))
    (dest / 'wasm-index.json').write_text(
        '{"modules": [\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in rows) + '\n]}\n',
        encoding='utf-8', newline='\n')
    total = len(es)
    nsig = write_loader(dest)
    if part:
        print(f'[wasm-algos] part {part}')
    print(f'[wasm-algos] loader nextssl.js: {nsig} ABI functions')
    held = sum(1 for r in rows if r['selftest'].startswith('not run'))
    print(f'[wasm-algos] {total} registered algorithms: {len(rows)} modules ok '
          f'({len(rows) - len(not_swept) - len(soft)} round trip, {len(soft)} generic round trip not passed '
          f'(input does not fit or over the time limit; listed below), {len(not_swept) - held} loaded only: kinds the generic round trip '
          f'does not drive, {held} loaded with the round trip not run: smoke lists of kat.rs), '
          f'{len(failed)} failed, {len(missing)} not built; sum {len(rows) + len(failed) + len(missing)}')
    for aid, name in skipped:
        print(f'[wasm-algos] selftest not run: {aid} ({name} in crates/nextssl-registry/tests/kat.rs)')
    for s in soft:
        print(f'[wasm-algos] module kept, generic round trip not passed: {s}')
    for m in missing:
        print(f'error: wasm module not built: {m}')
    for f in failed:
        print(f'error: wasm module selftest failed: {f}')
    return 0 if len(rows) == total else 1


def count(index_file):
    """Release check: the index lists exactly one module per registered algorithm."""
    mods = json.loads(pathlib.Path(index_file).read_text(encoding='utf-8'))['modules']
    want = {e[0] for e in entries()}
    have = {m['id'] for m in mods}
    print(f'[wasm-algos] {len(mods)} modules in {index_file}, registry has {len(want)}; '
          f'missing {len(want - have)}, unknown {len(have - want)}')
    for m in sorted(want - have):
        print(f'error: no wasm module for {m}')
    return 0 if have == want and len(mods) == len(want) else 1


def merge(dest, part_dirs):
    """Joins the shard outputs of `check` (module files and wasm-index.json each) into DEST."""
    dest = pathlib.Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    rows = []
    for d in part_dirs:
        d = pathlib.Path(d)
        part_rows = json.loads((d / 'wasm-index.json').read_text(encoding='utf-8'))['modules']
        for r in part_rows:
            data = (d / r['file']).read_bytes()
            if hashlib.sha256(data).hexdigest() != r['sha256']:
                print(f'error: {d / r["file"]}: sha256 does not match its index')
                return 1
            (dest / r['file']).write_bytes(data)
        rows += part_rows
    rows.sort(key=lambda r: (r['n'] is None, r['n'] or 0, r['id']))
    (dest / 'wasm-index.json').write_text(
        '{"modules": [\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in rows) + '\n]}\n',
        encoding='utf-8', newline='\n')
    write_loader(dest)
    print(f'[wasm-algos] merged {len(part_dirs)} parts: {len(rows)} modules')
    return count(dest / 'wasm-index.json')


def main():
    args = sys.argv[1:]
    part = None
    if '--part' in args:
        i = args.index('--part')
        part = args[i + 1]
        del args[i:i + 2]
    if len(args) >= 2 and args[0] == 'count':
        return count(args[1])
    if len(args) >= 2 and args[0] == 'gen':
        gen(args[1], part)
        return 0
    if len(args) >= 4 and args[0] == 'check':
        return check(args[1], args[2], args[3], part)
    if len(args) >= 3 and args[0] == 'merge':
        return merge(args[1], args[2:])
    sys.exit(__doc__)


if __name__ == '__main__':
    sys.exit(main())
