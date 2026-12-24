#!/usr/bin/env python3
"""Build every test binary, then run every test in its own process, in parallel, with a time limit.

    python3 tools/testrun.py --out test-report [--jobs N] [--timeout S] [--runner CMD] [-- CARGO BUILD ARGS]

Steps
  1. build: `cargo build --tests --keep-going --message-format=json-render-diagnostics <args>`
     (default args: --workspace). A crate that does not compile is reported as a compile error;
     every other crate is still built and tested.
  2. list:  `<binary> --list --format terse` for every test binary.
  3. run:   `<binary> --exact <test> --test-threads 1 --nocapture`, one process per test, --jobs at a
     time, in the package directory (as cargo test does). A test that runs longer than --timeout is
     killed and reported as a hang; a crash (signal, access violation, abort, UB trap) fails only that
     test. Nothing stops the run.
  4. report (in --out):
       test-summary.md     totals, failures by kind, one section per failing crate, slowest tests
       test-failures.json  the same data for tools (--rerun-failed reads it)
       test-full.log       build output and the output of every test that did not pass
       test-times.tsv      seconds per test
     The summary is also appended to $GITHUB_STEP_SUMMARY. Duplicates are folded (addresses, ids and
     sizes masked) and at most --max-per-algo distinct issues are kept per crate.

Exit status: 0 only when everything built and every test passed. Standard library only.
"""

import argparse
import collections
import concurrent.futures
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time

if os.name == 'nt':
    # No Windows crash/error dialogs: a crashing test must exit with its code instead of waiting on a
    # dialog until the timeout (child processes inherit the error mode).
    import ctypes
    ctypes.windll.kernel32.SetErrorMode(0x0001 | 0x0002 | 0x8000)  # FAILCRITICALERRORS|NOGPFAULTERRORBOX|NOOPENFILEERRORBOX

# With --deadline the build runs in batches of this many crates (see main()).
BATCH = 100
ANSI =re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
PANIC = re.compile(r"^thread '([^']*)'(?: \(\d+\))? panicked at (.+?):(\d+):\d+:$")
OVERFLOW = re.compile(r"^thread '([^']*)'(?: \(\d+\))? has overflowed its stack")
SAN_ERR = re.compile(r'^(?:==\d+==)?ERROR: (AddressSanitizer|LeakSanitizer|MemorySanitizer|ThreadSanitizer): (.*)$')
SAN_SUM = re.compile(r'^SUMMARY: (\w+Sanitizer): (.*)$')
UBSAN = re.compile(r'(\S+:\d+:\d+): runtime error: (.*)$')
FRAME = re.compile(r'^\s*#\d+ 0x[0-9a-f]+ in (\S+) (\S+)')
COULD_NOT = re.compile(r'^error: could not compile `([\w.-]+)`')
BUILD_SCRIPT = re.compile(r'^error: failed to run custom build command for `([\w.-]+) v')
MASK = [
    (re.compile(r'0x[0-9a-fA-F]+'), '0x…'),
    (re.compile(r'==\d+=='), '==…=='),
    (re.compile(r'\(\d+\)'), '(…)'),
    (re.compile(r'\b[0-9a-f]{16}\b'), '…'),
    (re.compile(r'\d+ byte\(s\)'), 'N byte(s)'),
    (re.compile(r'in \d+ (allocation|object)'), r'in N \1'),
]
# Windows NTSTATUS codes a crashing test process exits with.
NTSTATUS = {
    0xC0000005: 'access violation',
    0xC00000FD: 'stack overflow',
    0xC0000409: 'stack buffer overrun / fail fast (abort)',
    0xC000001D: 'illegal instruction',
    0xC0000374: 'heap corruption',
    0xC0000094: 'integer divide by zero',
    0x80000003: 'breakpoint',
}


def masked(s):
    for rx, rep in MASK:
        s = rx.sub(rep, s)
    return s


def pkg_name(package_id):
    """`path+file:///…/sha3#nextssl-algo-sha3@0.0.1` or `nextssl-algo-sha3 0.0.1 (path+…)` -> name."""
    m = re.search(r'#([\w.-]+)@', package_id)
    if m:
        return m.group(1)
    m = re.search(r'#([\w.-]+)$', package_id)
    if m and not re.match(r'^\d', m.group(1)):
        return m.group(1)
    if '#' in package_id:  # `…/dir/<name>#0.0.1`: name is the last path element
        return package_id.split('#')[0].rstrip('/').split('/')[-1]
    return package_id.split(' ')[0]


# ---------------------------------------------------------------------------------------------- build

def kill_tree(p):
    """Kill a process and every process it started (cargo -> rustc, build scripts, C compilers)."""
    if p.poll() is not None:
        return
    if os.name == 'posix':
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            p.kill()
    else:
        subprocess.run(['taskkill', '/T', '/F', '/PID', str(p.pid)], capture_output=True)


# Workspace-wide feature unification for every `cargo build -p ...` batch. Without it a dependency gets
# the features of the packages selected in that batch, so every new batch (the result cache selects a
# different set each run) builds nextssl-core, RustCrypto and every algorithm on top of them again under
# new hashes: CI run 48316432811 compiled the same 2359 crates as run 48201718144 and never got warm
# (wasm 1/2 stopped at the deadline, 0 tests run). With it every selection uses the features of the whole
# workspace, the same as `cargo build --workspace` (the fast test and the release), so each crate is built
# once. Stable cargo 1.99 has the setting only behind -Zfeature-unification; the channel override below
# unlocks it for cargo alone (rustc and build scripts do not read it, so no nightly feature reaches
# rustc). If a cargo release drops the override, cargo prints "ignoring `resolver.feature-unification`"
# and build() fails the run (no silent fallback to rebuilds).
SAME_FEATURES_ENV = {'__CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS': 'nightly',
                     'CARGO_UNSTABLE_FEATURE_UNIFICATION': 'true',
                     'CARGO_RESOLVER_FEATURE_UNIFICATION': 'workspace'}


def build(cargo, args, log, timings, extra_env=None, deadline=None):
    """Returns (rc, binaries, errors, stopped); stopped = killed at the deadline (time.time() value)."""
    cmd = shlex.split(cargo) + ['build', '--tests', '--keep-going', '--message-format=json-render-diagnostics']
    if timings:
        cmd.append('--timings')
    cmd += args
    shown = ' '.join(cmd)
    print('[testrun] build:', shown if len(shown) < 600 else shown[:600] + f' … ({len(args)} arguments)', flush=True)
    log.write('### build: ' + shown + '\n')
    env = dict(os.environ, CARGO_TERM_COLOR='never', **SAME_FEATURES_ENV, **(extra_env or {}))
    kw = {'start_new_session': True} if os.name == 'posix' else {}
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, **kw)
    stopped = [False]
    if deadline is not None:
        def stop_at_deadline():
            while p.poll() is None:
                if time.time() >= deadline:
                    stopped[0] = True
                    print('[testrun] deadline reached during the build: stopping cargo so the caches can be '
                          'saved (every library finished so far is kept)', flush=True)
                    kill_tree(p)
                    return
                time.sleep(5)
        threading.Thread(target=stop_at_deadline, daemon=True).start()
    binaries = []
    errors = collections.OrderedDict()
    stderr_lines = []

    def pump_stderr():
        for raw in p.stderr:
            text = ANSI.sub('', raw.decode('utf-8', 'replace').rstrip('\r\n'))
            sys.stderr.write(text + '\n')
            stderr_lines.append(text)

    t = threading.Thread(target=pump_stderr, daemon=True)
    t.start()
    for raw in p.stdout:
        line = raw.decode('utf-8', 'replace').strip()
        if not line.startswith('{'):
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        reason = msg.get('reason')
        if reason == 'compiler-artifact' and msg.get('profile', {}).get('test') and msg.get('executable'):
            binaries.append({
                'crate': pkg_name(msg['package_id']),
                'target': msg['target']['name'],
                'kind': msg['target']['kind'][0],
                'exe': msg['executable'],
                'dir': os.path.dirname(msg['manifest_path']),
            })
        elif reason == 'compiler-message' and msg.get('message', {}).get('level') == 'error':
            text = (msg['message'].get('rendered') or msg['message'].get('message') or '').strip()
            first = text.splitlines()[0] if text else 'error'
            errors.setdefault(pkg_name(msg['package_id']), []).append(('compile', first))
    rc = p.wait()
    t.join()
    if any('ignoring `resolver.feature-unification`' in x for x in stderr_lines):
        sys.exit('[testrun] cargo ignored resolver.feature-unification (see SAME_FEATURES_ENV): every batch '
                 'would rebuild the shared crates under new hashes; fix the cargo setting first')
    real = set(errors)  # crates with a compiler error message (a real compile error)
    for line in stderr_lines:
        log.write(line + '\n')
        m = COULD_NOT.match(line) or BUILD_SCRIPT.match(line)
        if m and m.group(1) not in errors:
            errors[m.group(1)] = [('compile', line.strip())]
    if stopped[0]:
        # Killed by the deadline while rustc or a build script ran: cargo reports "could not compile" /
        # "failed to run custom build" with no compiler error. Not built yet, so pending (deadline), not a
        # failure (runs 49296995846 windows-x64 1/5 and windows-arm64 4/5 failed on exactly this).
        for crate in [c for c in errors if c not in real]:
            errors[crate] = [('deadline', f'not built: stopped at the deadline while it compiled ({errors[crate][0][1]})')]
    # A build script failure has no compiler-message; keep the panic/error lines it printed.
    for crate in list(errors):
        if errors[crate] and errors[crate][0][1].startswith('error: failed to run custom build'):
            extra = [x.strip() for x in stderr_lines if crate in x and ('panicked' in x or 'error' in x)]
            errors[crate] += [('compile', x) for x in extra[:3]]
    return rc, binaries, errors, stopped[0]


# ---------------------------------------------------------------------------------------------- shards

def load_weights(path):
    """tools/ci_weights.tsv -> ({crate: build seconds}, {(crate, test): seconds}); empty when absent."""
    build_w, test_w = {}, {}
    if not path or not os.path.exists(path):
        return build_w, test_w
    with open(path, encoding='utf-8') as f:
        for line in f:
            if line.startswith('#') or not line.strip():
                continue
            kind, crate, test, secs = line.rstrip('\n').split('\t')
            if kind == 'build':
                build_w[crate] = float(secs)
            elif kind == 'test':
                test_w[(crate, test)] = float(secs)
    return build_w, test_w


def cargo_metadata(cargo):
    out = subprocess.run(shlex.split(cargo) + ['metadata', '--no-deps', '--format-version', '1'],
                         capture_output=True, check=True).stdout
    return json.loads(out)


def workspace_members(cargo, excluded, meta=None):
    meta = meta or cargo_metadata(cargo)
    members = set(meta['workspace_members'])
    return sorted(p['name'] for p in meta['packages'] if p['id'] in members and p['name'] not in excluded)


# ---------------------------------------------------------------------------------------------- result cache
#
# --result-cache DIR: a crate whose inputs are bit for bit the same as in an earlier run where it
# compiled (clippy included) and every one of its tests passed is not built or run again; the report
# lists it as "cached". The key of a crate is a SHA-256 over
#   * the content of every file of its own directory tree and of every path dependency, transitively
#     (an algorithm's whole family directory algos/<kind>/<family>/, so sibling parameter sets that
#     share sources are covered),
#   * the crates it is built from, transitively: name, version, source and enabled features of each, as cargo
#     resolves them for the whole workspace (feature unification: one manifest can change the code of a
#     dependency another crate shares, and that shows up in the features of that dependency). Until 0.0.2 the
#     whole Cargo.lock and every Cargo.toml were keyed instead, so replacing the one dependency of shamir
#     would have run all 3395 algorithms again on every platform,
#   * the files every crate can read: third_party/, docker/ (in the container only), the workspace Cargo.toml,
#     rust-toolchain.toml, .cargo/, tools/testrun.py,
#   * the toolchain (rustc -vV, cc/c++ --version, macOS SDK build / glibc version, runner OS, Docker
#     toolchain image), every environment
#     variable a build can read (CC*, CXX*, AR*, *FLAGS*, CARGO_*, RUST*, NEXTSSL_* except paths) and
#     the testrun options (cargo command, runner, limits, clippy, features).
# Anything else changes the key, and a crate whose key is new is built and tested in full, except
# the catalog crates (ALGO_CACHE_CRATES): their KAT and smoke loops skip the algorithms whose own
# per-algorithm key passed before (KAT_DONE_FILE), so one changed algorithm reruns only itself.
# --result-cache-write-only records results without skipping anything (the scheduled full run).

GLOBAL_INPUTS = ['third_party', 'docker', 'Cargo.toml', 'rust-toolchain.toml', '.cargo', 'tools/testrun.py']
LEGACY_GLOBAL_INPUTS = ['third_party', 'docker', 'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.cargo',
                        'tools/testrun.py']
# Frozen key inputs (owner rule 2026-12-07: a passed test is never run again while its code is the
# same). The harness (tools/testrun.py) and docker/ change how tests are scheduled and run, not what a
# test computes: every input that can change a result (compiler versions, flags, sanitizer options,
# environment, test options) is keyed on its own above and below. So these two enter the key as a
# fixed value: the digest they had at commit 5bcce9ff2/c4285d448, when every cached result of CI run
# 47675660587 was recorded ('crlf' = the Windows checkout, which converts *.py to CRLF).
# Bump RESULT_KEY_EPOCH (and so every key) only for a change that can make a passing test fail.
RESULT_KEY_EPOCH = 0
# --crate-timeout values added after the cached results were recorded. A longer limit cannot turn a
# recorded pass into a failure, but every limit enters the common key, so adding one dropped every
# cached result on every platform (CI run 47847376961: 0 of 226 crates cached per linux-x64 shard).
# A new crate limit goes here, so the keys stay those of the results already recorded.
LIMITS_NOT_KEYED = {'nextssl-algo-faest256sv3', 'nextssl-algo-faestem256sv3', 'nextssl-algo-edonk192k48n144nu4l4'}
FROZEN_DIGESTS = {
    'tools/testrun.py': {'lf': 'bd819c0b9edccc50d17ba4b8d7c1d3767b390c5df04ee112ecdb151766f2c54b',
                         'crlf': 'c11a1ec89a5624f7fd4e074212a9f9244e2fd759b992fd3f76c79d2f349be0f2'},
    'docker': {'lf': '8ef49aace982667cf72c39d43d7baaf82cbee878df082fd2a19d15b5586441c8'},
}


def frozen_digest(root, g):
    """The fixed key value of a FROZEN_DIGESTS input, matched to this checkout's line endings."""
    v = FROZEN_DIGESTS[g]
    if 'crlf' in v:
        with open(os.path.join(root, 'tools', 'testrun.py'), 'rb') as f:
            if b'\r\n' in f.read():
                return v['crlf']
    return v['lf']
# docker/ is read only by runs inside the test container (docker/test.sh); a platform runner never
# reads it, so a change there must not rerun every platform crate (run 45775068475: a docker/test.sh
# edit sent linux-x64 test 2/3 from 1-5 min to 17 min).
IN_CONTAINER = os.path.exists('/.dockerenv')
KEY_ENV = re.compile(r'^(CC|CXX|AR|CFLAGS|CXXFLAGS|RUSTFLAGS|RUSTDOCFLAGS|CARGO_|RUST|NEXTSSL_|TARGET_|HOST_|'
                     r'SMOKE_|ASAN_|UBSAN_|LSAN_|MSAN_|MIRI|WASMTIME|ImageOS$|RUNNER_OS$|'
                     r'RUNNER_ARCH$|MACOSX_|SDKROOT$|KAT_ONLY$|KAT_SKIP$|KAT_DONE_FILE$|KAT_SMOKE_DONE_FILE$)')
# KAT_ONLY / KAT_SKIP / KAT_DONE_FILE (crates/nextssl-registry/tests/kat.rs) leave algorithms out of the
# catalog tests: a pass under them proves only a subset, so they are keyed, and the per-algorithm
# cache is off while one is set (a subset pass would record every algorithm).
KAT_SUBSET_ENV = ('KAT_ONLY', 'KAT_SKIP', 'KAT_DONE_FILE', 'KAT_SMOKE_DONE_FILE')
KEY_ENV_SKIP = {'CARGO_HOME', 'CARGO_TARGET_DIR', 'RUSTUP_HOME', 'NEXTSSL_C_CACHE', 'NEXTSSL_REPORT_DIR',
                'NEXTSSL_RESULT_CACHE', 'NEXTSSL_RESULT_CACHE_WRITE_ONLY', 'NEXTSSL_SHARD', 'CARGO_TERM_COLOR',
                # compile caching only: sccache returns the output rustc would write.
                'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'CARGO_BUILD_RUSTC_WRAPPER'}


def tree_digest(path, memo):
    """SHA-256 over the relative path and content of every file below `path` (or of the file)."""
    path = os.path.normpath(path)
    if path in memo:
        return memo[path]
    import hashlib
    h = hashlib.sha256()
    if os.path.isfile(path):
        files = [path]
    else:
        files = []
        for root, dirs, names in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in ('target', '.git'))
            files += [os.path.join(root, n) for n in sorted(names)]
    for f in files:
        h.update(os.path.relpath(f, path).replace(os.sep, '/').encode() + b'\0')
        with open(f, 'rb') as fh:
            h.update(hashlib.sha256(fh.read()).digest())
    memo[path] = h.hexdigest()
    return memo[path]


# The release version is written only in these two manifests (tools/release_info.py) and their Cargo.lock
# entries. It is what nextssl_version() returns and changes no algorithm and no other crate, so a release
# commit that only sets the version keeps every recorded result: the common key reads these files with the
# version replaced by a fixed value. The two crates themselves are keyed with their real files (dirs_of).
RELEASE_CRATES = ('nextssl-ffi', 'nextssl-wasm')
RELEASE_FILES = {'Cargo.lock'} | {f'crates/{c}/Cargo.toml' for c in RELEASE_CRATES}
LOCK_VERSION = re.compile(rb'(name = "(?:' + '|'.join(RELEASE_CRATES).encode() + rb')"\r?\nversion = ")[^"]*"')
MANIFEST_VERSION = re.compile(rb'^(version = ")[^"]*"', re.M)


def without_release_version(rel, data):
    """`data` of the file `rel` ('/' form, relative to the root) with the release version masked."""
    if rel not in RELEASE_FILES:
        return data
    rx, n = (LOCK_VERSION, 0) if rel == 'Cargo.lock' else (MANIFEST_VERSION, 1)
    return rx.sub(rb'\g<1>0.0.2"', data, count=n)


def release_masked_digest(root, rel):
    """tree_digest() of one RELEASE_FILES file, without its release version."""
    import hashlib
    with open(os.path.join(root, rel), 'rb') as f:
        data = without_release_version(rel, f.read())
    return hashlib.sha256(b'.\0' + hashlib.sha256(data).digest()).hexdigest()


def tool_version(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ''


def key_options(a, limits, rest):
    """The testrun options that enter every result key (see result_keys)."""
    key_limits = {c: v for c, v in limits.items() if c not in LIMITS_NOT_KEYED}
    options = {'cargo': a.cargo, 'runner': a.runner, 'timeout': a.timeout, 'limits': key_limits,
               'clippy': a.clippy, 'umbrella': a.umbrella_features, 'args': rest}
    # Weight-based limits change which slow test may pass: keyed only when used, so the keys of
    # runs without them stay those of earlier runs.
    if a.timeout_factor:
        options['timeout_factor'] = [a.timeout_factor, a.min_timeout]
    return options


def toolchain_key(cargo, common):
    """Adds the toolchain, the system libraries and the environment to the hash `common`."""
    toolchain = [x for x in shlex.split(cargo)[1:] if x.startswith('+')]
    common.update(tool_version(['rustc'] + toolchain + ['-vV']).encode())
    for c in ('cc', 'c++', 'clang', 'clang-cl'):
        common.update(tool_version([c, '--version']).encode())
    # The system headers and libraries the compilers use (not the runner image version: GitHub rolls
    # several image versions at once with the same toolchain, and run 45828577802's macOS image change
    # dropped every cached result).
    common.update(tool_version(['xcrun', '--show-sdk-build-version']).encode())
    common.update(tool_version(['getconf', 'GNU_LIBC_VERSION']).encode())
    for k in sorted(os.environ):
        if KEY_ENV.match(k) and k not in KEY_ENV_SKIP:
            common.update(f'{k}={os.environ[k]}\n'.encode())


def resolved_crates(cargo, features):
    """(closure, label) of the workspace as cargo resolves it with `features`: closure(name, stop) is the set of
    package ids the member `name` is built from (itself included), not going through members in `stop`; label[id] is
    "name version source features" of a package. Members carry no version: theirs is fixed (Cargo.toml), except
    the release version of RELEASE_CRATES, which changes no result."""
    cmd = shlex.split(cargo) + ['metadata', '--format-version', '1']
    if features:
        cmd += ['--features', features]
    m = json.loads(subprocess.run(cmd, stdout=subprocess.PIPE, check=True).stdout)
    pkgs = {p['id']: p for p in m['packages']}
    deps, label = {}, {}
    for n in m['resolve']['nodes']:
        p = pkgs[n['id']]
        src = f"{p['version']} {p['source']}" if p['source'] else 'path'
        label[n['id']] = f"{p['name']} {src} [{','.join(sorted(n['features']))}]"
        deps[n['id']] = [d['pkg'] for d in n['deps']]
    members = {pkgs[i]['name']: i for i in m['workspace_members']}

    def closure(name, stop=()):
        top = members[name]
        skip = {members[x] for x in stop}
        out, todo = {top}, [top]
        while todo:
            for d in deps[todo.pop()]:
                if d not in out and d not in skip:
                    out.add(d)
                    todo.append(d)
        return out
    return closure, label


ALGO_ENTRY = re.compile(r'^    AlgoInfo \{\n        id: "([^"]+)",\n.*?^    \},\n', re.M | re.S)


def catalog_dir_digest(path):
    """(digest, {id: entry}) of a catalog crate's directory: the generated entry of each algorithm is taken out of
    src/generated.rs (it belongs to that algorithm's key) and the generated dependency list out of Cargo.toml (the
    resolved crates hold it), so adding or changing one algorithm leaves the keys of all others alone."""
    import hashlib
    h, entries = hashlib.sha256(), {}
    for base, dirs, names in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in ('target', '.git'))
        for n in sorted(names):
            rel = os.path.relpath(os.path.join(base, n), path).replace(os.sep, '/')
            with open(os.path.join(base, n), 'rb') as f:
                data = f.read()
            if rel == 'src/generated.rs':
                text = data.decode('utf-8').replace('\r\n', '\n')
                entries = {m.group(1): m.group(0) for m in ALGO_ENTRY.finditer(text)}
                data = ALGO_ENTRY.sub('', text).encode()
            elif rel == 'Cargo.toml':
                text = data.decode('utf-8').replace('\r\n', '\n')
                text = re.sub(r'(?m)^nextssl-algo-.*\n', '', text)
                data = re.sub(r'"dep:nextssl-algo-[^"]*",?\s*', '', text).encode()
            h.update(f'{rel}\0'.encode() + hashlib.sha256(data).digest())
    return h.hexdigest(), entries


def result_keys(cargo, meta, names, options):
    """({crate: key}, {catalog crate: {algorithm: key}}, names and ids that use LEGACY_CHANGED) for `names` (see the
    result cache comment above)."""
    import hashlib
    root = meta['workspace_root']
    by_name = {p['name']: p for p in meta['packages']}
    by_dir = {os.path.normpath(os.path.dirname(p['manifest_path'])): p for p in meta['packages']}
    algos = os.path.normpath(os.path.join(root, 'algos'))
    memo = {}

    def digest(d):
        return tree_digest(d, memo)

    def rel(d):
        return os.path.relpath(d, root).replace(os.sep, '/')

    def unit_dir(d):
        """An algorithm crate is keyed by its family directory (algos/<kind>/<family>)."""
        d = os.path.normpath(d)
        r_ = os.path.relpath(d, algos)
        if not r_.startswith('..') and len(r_.split(os.sep)) >= 3:
            return os.path.join(algos, *r_.split(os.sep)[:2])
        return d

    common = hashlib.sha256(b'keys by resolved dependencies\n')
    for g in GLOBAL_INPUTS:
        if g == 'docker' and not IN_CONTAINER:
            continue
        p = os.path.join(root, g)
        if os.path.exists(p):
            common.update(f'{g}={frozen_digest(root, g) if g in FROZEN_DIGESTS else digest(p)}\n'.encode())
    if RESULT_KEY_EPOCH:
        common.update(f'epoch={RESULT_KEY_EPOCH}\n'.encode())
    toolchain_key(cargo, common)
    common.update(json.dumps(options, sort_keys=True).encode())
    common = common.hexdigest()

    closure, label = resolved_crates(cargo, options['umbrella'])
    dirs = {}

    def dirs_of(pkg):
        name = pkg['name']
        if name in dirs:
            return dirs[name]
        dirs[name] = set()  # cycle guard (dev-dependencies)
        out = {unit_dir(os.path.dirname(pkg['manifest_path']))}
        for dep in pkg.get('dependencies', []):
            p = dep.get('path')
            if not p:
                continue
            sub = by_dir.get(os.path.normpath(p))
            out |= dirs_of(sub) if sub is not None else {unit_dir(p)}
        dirs[name] = out
        return out

    def key(start, ids, ds):
        h = hashlib.sha256(start.encode())
        for x in sorted(label[i] for i in ids):
            h.update(f'{x}\n'.encode())
        for d in sorted(ds):
            h.update(f'{rel(d)}={digest(d)}\n'.encode())
        return h.hexdigest()

    def changed(ids):
        return any(label[i].startswith(LEGACY_CHANGED + ' ') for i in ids)

    keys, fresh = {}, set()
    for n in names:
        ids = closure(n)
        keys[n] = key(common, ids, dirs_of(by_name[n]))
        if changed(ids):
            fresh.add(n)

    # Per-algorithm keys of the catalog crates (see ALGO_CACHE_CRATES): base = what the crate is built from
    # without its algorithms, an algorithm's key = base + its own generated entry, resolved crates and directories.
    # A directory below algos/ that no algorithm package covers stays in the base, so every input is in some key.
    # Known residual: all algorithm C libraries link into this one test binary, so a symbol clash between two of
    # them could change an unchanged algorithm; the symbols layer (xtask check-symbols) rejects every unprefixed,
    # common or weak global of a C upstream, which closes that path.
    algo = {}
    for n in names:
        if n not in ALGO_CACHE_CRATES:
            continue
        deps = [d['name'] for d in by_name[n].get('dependencies', [])
                if d['name'].startswith(ALGO_PREFIX) and d['name'] in by_name]
        own = {dep: {d for d in dirs_of(by_name[dep]) if not os.path.relpath(d, algos).startswith('..')}
               for dep in deps}
        here = os.path.normpath(os.path.dirname(by_name[n]['manifest_path']))
        dig, entries = catalog_dir_digest(here)
        covered = set().union({here}, *own.values())
        base = key(f'{common}\n{n}\n{dig}\n', closure(n, deps), dirs_of(by_name[n]) - covered)
        per = {}
        for dep in deps:
            i = dep[len(ALGO_PREFIX):]
            ids = closure(dep)
            per[i] = key(f'{base}\n{entries.get(i, "")}\n', ids, own[dep])
            if changed(ids):
                fresh.add(i)
        algo[n] = per
    return keys, algo, fresh


# Results recorded before the keys followed the resolved dependencies (up to 0.0.2) stay valid: the old formula,
# with the digests that the files changed since then had at commit 56925790e. It is only asked for crates and
# algorithms that do not use LEGACY_CHANGED, the one dependency changed in between (tools comparison of both trees,
# 2026-12-13: the resolved dependencies of every other crate are the same). A hit is written back with the new key.
# Remove this block once every platform's merged results hold new keys.
LEGACY_CHANGED = 'blahaj'
LEGACY_DIGESTS = {
    'Cargo.lock': {'lf': '4bfb9dea43d913e5b2a46169f0348c1f575624e1ba08df5282d204c3ab984a20',
                   'crlf': '17bba6a8302995eceb8700066d98c9b708da5f674e5b12f735685d158ccc48b0'},
    'algos/threshold/shamir/shamir/Cargo.toml': 'c3a18910890e0c1af2455071e2c3038c0789c5522ac751d41c32dce77948a944',
    'crates/nextssl-registry': 'd42829b396ae858061b65c13f9653be9e9e5c3327323922167b215de22f14313',
}


def legacy_digest(root, rel, live):
    """The recorded digest of `rel` ('/' form), or live() when it has not changed since."""
    d = LEGACY_DIGESTS.get(rel)
    if isinstance(d, dict):
        with open(os.path.join(root, rel), 'rb') as f:
            return d['crlf' if b'\r\n' in f.read() else 'lf']
    return d or live()


def legacy_result_keys(cargo, meta, names, options):
    """result_keys() as it was up to 0.0.2, see LEGACY_DIGESTS."""
    import hashlib
    root = meta['workspace_root']
    by_name = {p['name']: p for p in meta['packages']}
    by_dir = {os.path.normpath(os.path.dirname(p['manifest_path'])): p for p in meta['packages']}
    algos = os.path.normpath(os.path.join(root, 'algos'))

    def unit_dir(d):
        """An algorithm crate is keyed by its family directory (algos/<kind>/<family>)."""
        d = os.path.normpath(d)
        rel = os.path.relpath(d, algos)
        if not rel.startswith('..') and len(rel.split(os.sep)) >= 3:
            return os.path.join(algos, *rel.split(os.sep)[:2])
        return d

    memo = {}
    common = hashlib.sha256()
    for g in LEGACY_GLOBAL_INPUTS:
        if g == 'docker' and not IN_CONTAINER:
            continue
        p = os.path.join(root, g)
        if os.path.exists(p):
            if g in FROZEN_DIGESTS:
                d = frozen_digest(root, g)
            else:
                d = legacy_digest(root, g, lambda: tree_digest(p, memo))
            common.update(f'{g}={d}\n'.encode())
    if RESULT_KEY_EPOCH:
        common.update(f'epoch={RESULT_KEY_EPOCH}\n'.encode())
    toolchain_key(cargo, common)
    common.update(json.dumps(options, sort_keys=True).encode())
    # Cargo (resolver 2) compiles a dependency shared by the crates of one cargo call once, with the
    # union of the features they ask for, so any manifest can change another crate's code (e.g. sha2
    # "force-soft" in one crate switches the SHA-256 backend of all). Cargo.lock records versions,
    # not features: every workspace member's and every vendored path crate's Cargo.toml is keyed.
    manifests = {os.path.normpath(p['manifest_path']) for p in meta['packages']}
    for top in ('algos', 'crates', 'xtask', 'third_party'):
        for r_, ds_, fs_ in os.walk(os.path.join(root, top)):
            ds_[:] = sorted(x for x in ds_ if x not in ('target', '.git'))
            if 'Cargo.toml' in fs_:
                manifests.add(os.path.normpath(os.path.join(r_, 'Cargo.toml')))
    for m in sorted(manifests):
        rel = os.path.relpath(m, root).replace(os.sep, '/')
        d = legacy_digest(root, rel, lambda: release_masked_digest(root, rel) if rel in RELEASE_FILES else tree_digest(m, memo))
        common.update(f'{os.path.relpath(m, root)}={d}\n'.encode())
    common = common.hexdigest()

    closure = {}

    def dirs_of(pkg):
        name = pkg['name']
        if name in closure:
            return closure[name]
        closure[name] = set()  # cycle guard (dev-dependencies)
        out = {unit_dir(os.path.dirname(pkg['manifest_path']))}
        for dep in pkg.get('dependencies', []):
            p = dep.get('path')
            if not p:
                continue
            sub = by_dir.get(os.path.normpath(p))
            if sub is not None:
                out |= dirs_of(sub)
            else:
                out.add(unit_dir(p))
        closure[name] = out
        return out

    keys = {}
    for n in names:
        h = hashlib.sha256(common.encode())
        for d in sorted(dirs_of(by_name[n])):
            h.update(f'{os.path.relpath(d, root)}={tree_digest(d, memo)}\n'.encode())
        keys[n] = h.hexdigest()

    # Per-algorithm keys of the catalog crates (see ALGO_CACHE_CRATES): base = the crate's whole key
    # input except the directories of its algorithm dependencies; an algorithm's key = base + the
    # directories of that algorithm's own closure below algos/. A directory of the closure that no
    # algorithm package covers stays in the base, so every input is in some key.
    algo = {}
    for n in names:
        if n not in ALGO_CACHE_CRATES:
            continue
        deps = [d['name'] for d in by_name[n].get('dependencies', []) if d['name'].startswith(ALGO_PREFIX)]
        own = {}
        for dep in deps:
            if dep in by_name:
                own[dep[len(ALGO_PREFIX):]] = {d for d in dirs_of(by_name[dep])
                                               if not os.path.relpath(d, algos).startswith('..')}
        covered = set().union(*own.values()) if own else set()
        base = hashlib.sha256(common.encode())
        for d in sorted(dirs_of(by_name[n]) - covered):
            rel = os.path.relpath(d, root).replace(os.sep, '/')
            dig = legacy_digest(root, rel, lambda: tree_digest(d, memo))
            base.update(f'{os.path.relpath(d, root)}={dig}\n'.encode())
        # Every manifest is already in `common` (feature unification, see above). Known residual: all
        # algorithm C libraries link into this one test binary, so a symbol clash between two of them
        # could change an unchanged algorithm; the symbols layer (xtask check-symbols) rejects every
        # unprefixed, common or weak global of a C upstream, which closes that path.
        base = base.hexdigest()
        per = {}
        for i, ds in own.items():
            h = hashlib.sha256(f'{n}\n{base}\n'.encode())
            for d in sorted(ds):
                h.update(f'{os.path.relpath(d, root)}={tree_digest(d, memo)}\n'.encode())
            per[i] = h.hexdigest()
        algo[n] = per
    return keys, algo


# Crates whose tests walk the whole catalog (crates/nextssl-registry/tests/kat.rs): when such a crate
# must run, the algorithms whose per-algorithm key passed before are listed in KAT_DONE_FILE and not
# smoked or replayed again. A change in the crate itself, the harness, nextssl-core or any other
# non-algorithm input changes the base and so every algorithm key: then the whole catalog runs.
ALGO_CACHE_CRATES = {'nextssl-registry'}
ALGO_PREFIX = 'nextssl-algo-'


def algo_cache_file(cache_dir, crate):
    return os.path.join(cache_dir, crate + '.algos.json')


def algo_done(cache_dir, crate, per):
    """Algorithm ids whose recorded key equals the current one."""
    try:
        with open(algo_cache_file(cache_dir, crate), encoding='utf-8') as f:
            rec = json.load(f)
    except (OSError, ValueError):
        return []
    return sorted(i for i, k in per.items() if rec.get(i) == k)


# Per-algorithm smoke cache (owner rule 2026-12-07, CI run 47733652654): the catalog crate's whole-crate
# record above is written only when every test of the crate passed, so while any algorithm fails all
# 3395 were smoked again in every run (85-110 min of shard 1 on every platform). The smoke parts print
# `[smoke-ok] <id>` for each algorithm that passed; those ids are recorded with their per-algorithm key
# at once, whatever happens to the rest of the test, and left out of the smoke parts of later runs
# (KAT_SMOKE_DONE_FILE, kat.rs). The KAT replay and the other catalog tests still run every algorithm.
def smoke_cache_file(cache_dir, crate):
    return os.path.join(cache_dir, crate + '.smoke.json')


def smoke_record(cache_dir, crate):
    try:
        with open(smoke_cache_file(cache_dir, crate), encoding='utf-8') as f:
            rec = json.load(f)
        return rec if isinstance(rec, dict) else {}
    except (OSError, ValueError):
        return {}


def smoke_done(cache_dir, crate, per):
    """Algorithm ids whose smoke run passed with the current per-algorithm key."""
    rec = smoke_record(cache_dir, crate)
    return sorted(i for i, k in per.items() if rec.get(i) == k)


def write_smoke(cache_dir, crate, ids, per):
    """Add `ids` (passed now) with their current keys to the crate's smoke record."""
    rec = smoke_record(cache_dir, crate)
    rec.update({i: per[i] for i in ids if i in per})
    tmp = smoke_cache_file(cache_dir, crate) + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(rec, f, sort_keys=True, indent=0)
    os.replace(tmp, smoke_cache_file(cache_dir, crate))


def cache_file(cache_dir, crate):
    return os.path.join(cache_dir, crate + '.pass')


def migrate_records(cache_dir, legacy, keys, algo, fresh):
    """Give records that match their legacy key (LEGACY_DIGESTS) the current key."""
    old_keys, old_algo = legacy
    moved = 0
    for c, k in keys.items():
        if c not in fresh and c not in algo and cached_pass(cache_dir, c, old_keys[c]):
            with open(cache_file(cache_dir, c), encoding='utf-8') as f:
                rest = f.read().split('\n', 1)[1]
            with open(cache_file(cache_dir, c), 'w', encoding='utf-8', newline='\n') as f:
                f.write(f'{k}\n{rest}')
            moved += 1
    for c, per in algo.items():
        for path in (algo_cache_file(cache_dir, c), smoke_cache_file(cache_dir, c)):
            try:
                with open(path, encoding='utf-8') as f:
                    rec = json.load(f)
            except (OSError, ValueError):
                continue
            hit = {i: per[i] for i, k in old_algo[c].items() if i not in fresh and rec.get(i) == k}
            if hit:
                rec.update(hit)
                with open(path, 'w', encoding='utf-8', newline='\n') as f:
                    json.dump(rec, f, sort_keys=True, indent=0)
                moved += len(hit)
    if moved:
        print(f'[testrun] result cache: {moved} earlier result(s) carried over to the current keys', flush=True)


def cached_pass(cache_dir, crate, key):
    try:
        with open(cache_file(cache_dir, crate), encoding='utf-8') as f:
            return f.readline().strip() == key
    except OSError:
        return False


def shard_packages(names, k, n, build_w, test_w):
    """Split the workspace into n shards of about equal expected time; return shard k's packages.

    Every crate that is not an algorithm (registry, ffi, root, ...) links the whole catalog, so they all
    go to shard 1, whose load starts with the build of every algorithm library. The algorithms are then
    placed greedily, heaviest first, on the least loaded shard. A crate missing from the weights gets
    the median weight, so a new algorithm is always placed. Deterministic for the same inputs.
    With --select algos `names` holds no catalog crate, and shard 1 starts empty like the others."""
    per_test = collections.Counter()
    for (crate, _), s in test_w.items():
        per_test[crate] += s
    def weight(c):
        return build_w.get(c, med) + per_test.get(c, 0.0)
    known = sorted(build_w.get(c, 0.0) + per_test.get(c, 0.0) for c in names if c in build_w)
    med = known[len(known) // 2] if known else 1.0
    algos = [c for c in names if c.startswith('nextssl-algo-')]
    others = [c for c in names if not c.startswith('nextssl-algo-')]
    loads = [0.0] * n
    bins = [[] for _ in range(n)]
    bins[0] = list(others)
    if others:
        loads[0] = sum(weight(c) for c in others) + sum(build_w.get(c, med) for c in algos)
    for c in sorted(algos, key=lambda c: (-weight(c), c)):
        i = min(range(n), key=lambda j: (loads[j], j))
        bins[i].append(c)
        loads[i] += weight(c)
    return sorted(bins[k - 1]), loads


# The catalog crates (registry, ffi, root, ...) link every algorithm. Cargo compiles a shared dependency with
# the union of the features the selected packages ask for, so the package list decides the features of serde,
# syn and zerocopy, on which every algorithm library is built: a list that lacked one catalog crate (because
# its pass was cached) compiled ~3600 libraries and reran every build script although nothing had changed
# (CI runs 48797154921 and 48864137168, windows-x64 1/3: 114 and 75+ min for 7 crates; asan 1/3 and wasm 1/2
# the same way). So the catalog crates are always built as one fixed group, in one cargo call, when any of
# them must be built; only the ones that need it are tested. The support crates below the algorithms change
# the features too and are built in a call of their own, as is xtask unless --catalog-extra names it.
CATALOG_SUPPORT = {'nextssl-bignum', 'nextssl-cbuild', 'nextssl-core', 'nextssl-ntl', 'nextssl-ossl-min', 'xtask'}


def catalog_group(names, extra=()):
    """The catalog crates of this shard's full selection `names` (cached or not), always built together."""
    return sorted(c for c in names if c in extra or not (c.startswith(ALGO_PREFIX) or c in CATALOG_SUPPORT))


def build_sets(pkgs, group, batch):
    """Package lists, one per cargo call, for the crates `pkgs` that must be built: algorithms in lists of at
    most `batch`, then the support crates, then the whole catalog `group` when one of it is needed (with the
    last algorithms when they fit: algorithms do not change the group's features). batch 0: no limit."""
    g = set(group)
    algos = sorted(p for p in pkgs if p.startswith(ALGO_PREFIX))
    support = sorted(p for p in pkgs if not p.startswith(ALGO_PREFIX) and p not in g)
    size = batch or max(1, len(algos) + len(group))
    sets = [algos[i:i + size] for i in range(0, len(algos), size)]
    if support:
        sets.insert(0, support)
    if g & set(pkgs):
        if sets and sets[-1] is not support and len(sets[-1]) + len(group) <= size:
            sets[-1] = sets[-1] + list(group)
        else:
            sets.append(list(group))
    return sets


def clippy_env(cargo):
    """RUSTC_WORKSPACE_WRAPPER=clippy-driver: the same compile that builds the tests also runs clippy
    on every workspace crate, with warnings as errors (as `cargo clippy -- -D warnings`)."""
    toolchain = [a[1:] for a in shlex.split(cargo)[1:] if a.startswith('+')]
    cmd = ['rustup', 'which'] + (['--toolchain', toolchain[0]] if toolchain else []) + ['clippy-driver']
    driver = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    return {'RUSTC_WORKSPACE_WRAPPER': driver, 'CLIPPY_ARGS': '-D__CLIPPY_HACKERY__warnings__CLIPPY_HACKERY__'}


# ---------------------------------------------------------------------------------------------- run

MEM_LIMIT = [0]  # bytes of address space per test process (--mem-limit-gb), 0 = none


def _limit_memory(limit):
    def apply():
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    return apply


def run_proc(cmd, cwd, env, timeout, mem_limit=None):
    """Run one process; returns (rc, output, seconds, timed_out). Kills the whole process group on timeout.
    mem_limit: bytes of address space for this process (Linux/macOS), None = MEM_LIMIT."""
    t0 = time.time()
    kw = {}
    if os.name == 'posix':
        kw['start_new_session'] = True
        mem = MEM_LIMIT[0] if mem_limit is None else mem_limit
        if mem:
            kw['preexec_fn'] = _limit_memory(mem)
    else:
        kw['creationflags'] = subprocess.CREATE_NEW_PROCESS_GROUP
    try:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, **kw)
    except OSError as e:
        return -1, f'could not start: {e}', 0.0, False
    try:
        out, _ = p.communicate(timeout=timeout)
        timed_out = False
    except subprocess.TimeoutExpired:
        timed_out = True
        if os.name == 'posix':
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
        else:
            subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)], capture_output=True)
        p.kill()
        out, _ = p.communicate()
    text = ANSI.sub('', out.decode('utf-8', 'replace')).replace('\r\n', '\n')
    return p.returncode, text, time.time() - t0, timed_out


def env_for(b):
    env = dict(os.environ, CARGO_MANIFEST_DIR=b['dir'], CARGO_PKG_NAME=b['crate'], RUST_BACKTRACE='0')
    return env


def list_tests(b, runner, timeout):
    """(tests to run, tests marked #[ignore], output); (None, None, output) when listing failed.
    libtest lists ignored tests too; running one with --exact runs nothing ("0 passed; 1 ignored"),
    which used to be reported as a failure (run 47539160460). They are listed apart and reported."""
    def terse(extra):
        rc, out, _, timed_out = run_proc(runner + [b['exe'], '--list', '--format', 'terse'] + extra, b['dir'],
                                         env_for(b), timeout)
        if rc != 0 or timed_out:
            return None, out
        return [ln[:-len(': test')] for ln in out.splitlines() if ln.endswith(': test')], out
    names, out = terse([])
    if names is None:
        return None, None, out
    ignored, out2 = terse(['--ignored'])
    if ignored is None:
        return None, None, out + out2
    skip = set(ignored)
    return [n for n in names if n not in skip], sorted(skip), out


def exit_issue(rc, timed_out, timeout):
    if timed_out:
        return ('hang', f'killed after {timeout} s (no result)')
    if rc is None:
        return None
    if rc < 0 and os.name == 'posix':
        try:
            name = signal.Signals(-rc).name
        except ValueError:
            name = str(-rc)
        return ('crash', f'signal {-rc} ({name})')
    code = rc & 0xFFFFFFFF
    if code in NTSTATUS:
        return ('crash', f'exit 0x{code:08X} ({NTSTATUS[code]})')
    if rc >= 128 + 1 and rc <= 128 + 64:
        # wasmtime / shells report a signal as 128 + n.
        return ('crash', f'exit status {rc} (signal {rc - 128})')
    if rc not in (0, 101):
        return ('crash', f'exit status {rc}')
    return None


def stack_of(lines, start, depth=8):
    """The report's frames below line START as ' <- fn (dir/file:line)', up to the next report; sanitizer
    runtime and libc frames are skipped. With the ASan layer's -gline-tables-only each C frame names its
    source line, so the CI log alone shows the call path of every UB and memory error."""
    out = []
    for f in lines[start:start + 80]:
        if 'runtime error:' in f or SAN_ERR.match(f):
            break
        fm = FRAME.match(f)
        if not fm:
            if out and not f.strip():
                break
            continue
        fn, loc = fm.group(1), fm.group(2).strip('()')
        if any(x in loc for x in ('compiler-rt', 'sanitizer_common', 'libc.so', 'libc-', '/rustc/')):
            continue
        out.append(f" <- {fn} ({'/'.join(loc.split('/')[-3:])})")
        if len(out) >= depth:
            break
    return ''.join(out)


SAN_CHECK = re.compile(r'(load of misaligned|store to misaligned|member access within misaligned|'
                       r'left shift of negative|left shift of|shift exponent|signed integer overflow|'
                       r'index -?\d+ out of bounds|call to function|null pointer|negation of|division by zero|'
                       r'[\w-]+-buffer-overflow|use-after-\w+|detected memory leaks|[\w-]+-param-overlap|'
                       r'SEGV|SIGILL|double-free|attempting free)')


def sanitizer_groups(failures, out_dir):
    """Groups every sanitizer issue by (check, first source location or function) with its crates, worst
    first, into sanitizer-groups.txt and the log: one line per root cause instead of one per crate."""
    groups = collections.OrderedDict()
    for f in failures:
        for i in f['issues']:
            if i['kind'] != 'sanitizer' or i['text'].startswith('SUMMARY'):
                continue  # a SUMMARY line repeats the report it closes
            t = i['text']
            chk = SAN_CHECK.search(t)
            loc = re.search(r'([\w.+-]+\.(?:c|cc|cpp|cxx|h|hpp|inc|S|s)):(\d+)', t)
            fn = re.search(r' in (nextssl\w*?__)?(\w+)', t)
            where = f'{loc.group(1)}:{loc.group(2)}' if loc else (fn.group(2) if fn else '?')
            g = groups.setdefault((chk.group(1) if chk else '?', where), {'crates': [], 'example': t})
            c = f['crate'].removeprefix('nextssl-algo-')
            if c not in g['crates']:
                g['crates'].append(c)
    if not groups:
        return
    rows = sorted(groups.items(), key=lambda kv: -len(kv[1]['crates']))
    lines = [f"[{len(g['crates'])}] {chk} @ {where}: {' '.join(g['crates'])}\n    e.g. {masked(g['example'])[:900]}"
             for (chk, where), g in rows]
    with open(os.path.join(out_dir, 'sanitizer-groups.txt'), 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('\n'.join(lines) + '\n')
    print(f'[testrun] sanitizer issues in {len(rows)} group(s) '
          f"({sum(len(g['crates']) for _, g in rows)} crate entries):", flush=True)
    for ln in lines:
        print(f'[testrun]   {ln}', flush=True)


def issues_of(lines, rc, timed_out, timeout, ran_one):
    out = []
    for i, line in enumerate(lines):
        if line.startswith('memory allocation of ') and line.rstrip().endswith('failed'):
            out.append(('memory', f'{line.strip()} (per-test limit --mem-limit-gb, or a runaway allocation)'))
            continue
        m = PANIC.match(line)
        if m:
            msg = lines[i + 1].strip() if i + 1 < len(lines) else ''
            out.append(('panic', f'panicked at {m.group(2)}:{m.group(3)}: {msg}'))
            continue
        m = OVERFLOW.match(line)
        if m:
            out.append(('stack-overflow', 'stack overflow'))
            continue
        m = SAN_ERR.match(line)
        if m:
            where = ''
            for f in lines[i + 1:i + 40]:
                fm = FRAME.match(f)
                if fm and ('nextssl' in fm.group(1) or '/algos/' in fm.group(2)):
                    where = f' in {fm.group(1)} {fm.group(2)}'
                    break
            out.append(('sanitizer', f'{m.group(1)}: {m.group(2)}{where}{stack_of(lines, i + 1)}'))
            continue
        m = SAN_SUM.match(line)
        if m:
            # UBSan's summary repeats its runtime-error line (listed below); keep the others.
            if m.group(1) != 'UndefinedBehaviorSanitizer':
                out.append(('sanitizer', f'SUMMARY {m.group(1)}: {m.group(2)}'))
            continue
        m = UBSAN.search(line)
        if m:
            out.append(('sanitizer', f'UBSan at {m.group(1)}: {m.group(2)}{stack_of(lines, i + 1)}'))
    e = exit_issue(rc, timed_out, timeout)
    if e:
        out.append(e)
    if not out and rc == 0 and not timed_out and not ran_one:
        out.append(('failed', 'the test filter matched no test (binary out of date?)'))
    if not out and (rc != 0 or timed_out):
        out.append(('failed', f'test failed, exit status {rc} (see test-full.log)'))
    return out


def fold(issues, cap):
    seen = collections.OrderedDict()
    for kind, text in issues:
        key = (kind, masked(text))
        if key in seen:
            seen[key]['count'] += 1
        else:
            seen[key] = {'kind': kind, 'text': text, 'count': 1}
    distinct = list(seen.values())
    return distinct[:cap], max(0, len(distinct) - cap), len(issues)


# ---------------------------------------------------------------------------------------------- report

def markdown(r):
    status = 'PASS' if r['ok'] else 'FAIL'
    out = [
        f'## Test report: {status}',
        '',
        f"build `{r['build_command']}` exit status {r['build_exit_status']}; {r['seconds']} s in total "
        f"(build {r['build_seconds']} s, tests {r['test_seconds']} s, {r['jobs']} at a time, limit {r['timeout']} s per test)",
        '',
        '| test binaries | tests run | passed | failed | hung | crates not compiled | failing crates |',
        '|---|---|---|---|---|---|---|',
        f"| {r['test_binaries']} | {r['tests_run']} | {r['tests_passed']} | {r['tests_failed']} | {r['tests_hung']} "
        f"| {r['crates_not_compiled']} | {r['failing_crates']} |",
        '',
    ]
    if r.get('crates_cached'):
        out += [f"{r['crates_cached']} crate(s) not built or run: their inputs are bit for bit those of an "
                'earlier run where they compiled and every test passed (tools/testrun.py --result-cache).', '']
    if r['failing_crates_by_kind']:
        out += ['| kind | crates |', '|---|---|']
        out += [f'| {k} | {n} |' for k, n in r['failing_crates_by_kind'].items()]
        out.append('')
    if r['build_exit_status'] != 0 and not r['crates_not_compiled']:
        out += ['The build failed but no crate was named; read test-full.log.', '']
    if r.get('build_stopped_at_deadline') or r.get('tests_not_run_deadline'):
        out += [f"Deadline reached: build stopped = {r.get('build_stopped_at_deadline')}, "
                f"{r.get('tests_not_run_deadline', 0)} test(s) not run or cut short (kind `deadline` below).", '']
    if r.get('ignored'):
        out += [f"{r['tests_ignored']} test(s) marked `#[ignore]` in the source (reason in the source), not run:", '']
        out += [f"- {i['crate']} :: {i['test']}" for i in r['ignored'][:200]]
        out.append('')
    for a in r['failures']:
        tests = ', '.join(a['tests'][:5]) + (' …' if len(a['tests']) > 5 else '')
        out.append(f"### {a['crate']}" + (f' ({tests})' if tests else ''))
        for i in a['issues']:
            times = f" (x{i['count']})" if i['count'] > 1 else ''
            text = i['text'][:400].replace('`', "'")
            out.append(f"- **{i['kind']}**{times}: `{text}`")
        if a['distinct_not_shown']:
            out.append(f"- … {a['distinct_not_shown']} more distinct issue(s) not shown (cap {r['max_issues_per_algo']})")
        out.append('')
    if r['slowest']:
        out += ['### Slowest tests', '', '| seconds | crate | test |', '|---|---|---|']
        out += [f"| {s['seconds']} | {s['crate']} | {s['test']} |" for s in r['slowest']]
        out.append('')
    return '\n'.join(out) + '\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--out', default='test-report')
    ap.add_argument('--jobs', type=int, default=os.cpu_count() or 2, help='tests run at the same time')
    ap.add_argument('--timeout', type=int, default=600, help='seconds one test may run before it is killed')
    ap.add_argument('--crate-timeout', action='append', default=[], metavar='CRATE=SECONDS',
                    help='a different limit for every test of one crate (e.g. the registry smoke, which '
                         'walks the whole catalog in one test); may be repeated')
    ap.add_argument('--max-per-algo', type=int, default=5)
    ap.add_argument('--cargo', default='cargo', help='cargo command, e.g. "cargo +nightly"')
    ap.add_argument('--runner', default='', help='prefix for every test binary, e.g. "wasmtime run --dir=/src"')
    ap.add_argument('--timings', action='store_true', help='cargo --timings; the HTML report is copied to --out')
    ap.add_argument('--rerun-failed', metavar='JSON', help='run only the crates that failed in this report')
    ap.add_argument('--shard', metavar='K/N', help='build and test only shard K of N (see shard_packages)')
    ap.add_argument('--weights', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ci_weights.tsv'),
                    help='build and test seconds per crate/test (tools/ci_weights.py): shard balance, test order')
    ap.add_argument('--clippy', action='store_true', help='run clippy -D warnings in the same compile')
    ap.add_argument('--umbrella-features', default='',
                    help='cargo features enabled whenever the non-algorithm crates are built, e.g. '
                         'nextssl-registry/copyleft,nextssl-registry/all-heavy')
    ap.add_argument('--result-cache', metavar='DIR', help='skip crates whose inputs passed before (see above)')
    ap.add_argument('--result-cache-write-only', action='store_true',
                    help='with --result-cache: run everything, only record the passes')
    ap.add_argument('--select', choices=('all', 'algos', 'catalog'), default='all',
                    help='with --workspace: every crate (default), only the algorithm crates, or only the '
                         'crates that link the whole catalog (registry, ffi, root, ...); see ci.yml layers')
    ap.add_argument('--timeout-factor', type=float, default=0.0,
                    help='a test with a known time (weights file) gets max(--min-timeout, factor x that time), '
                         'at most --timeout; 0 = every test gets --timeout')
    ap.add_argument('--min-timeout', type=int, default=60)
    ap.add_argument('--mem-limit-gb', type=float, default=0,
                    help='Linux/macOS: address-space limit per test process; a test above it fails alone '
                         'instead of exhausting the runner (CI runners died in run 47570503869). Not with ASan.')
    ap.add_argument('--crate-mem-limit-gb', action='append', default=[], metavar='CRATE=GB',
                    help='a different --mem-limit-gb for every test of one crate (an upstream that needs more, '
                         'e.g. preon192 allocates 6 GiB of dense R1CS); such tests also run in the one-at-a-time '
                         'heavy lane, so only one of them runs at once; may be repeated')
    ap.add_argument('--heavy-secs', type=float, default=0,
                    help='tests whose known time (weights file) is at least this run one at a time, beside '
                         'the lighter ones; 0 = no such rule')
    ap.add_argument('--deadline', type=int, default=0, metavar='SECONDS',
                    help='stop building / starting tests this many seconds after start, so the job can still '
                         'save its caches before the CI job limit; everything not done is reported')
    ap.add_argument('--deadline-grace', type=int, default=0, metavar='SECONDS',
                    help='a test started before the deadline may run this much past it (up to its own limit): '
                         'a test that needs longer than the deadline (XMSS 2^16 trees, gui-448: 5-10 min) can '
                         'then pass once and be cached, instead of being cut at the deadline in every run')
    ap.add_argument('--plan-out', metavar='PATH',
                    help='only compute which crates must be built (result cache), write "build=N" to PATH and exit; '
                         'CI skips restoring the compile caches when N is 0')
    ap.add_argument('--catalog-extra', action='append', default=[], metavar='CRATE',
                    help='a support crate that belongs to the fixed catalog group (see CATALOG_SUPPORT); may be '
                         'repeated. Not keyed: it only decides which crates one cargo call builds together')
    ap.add_argument('--complete-marker', metavar='PATH',
                    help='write this file when the build ran to its end (not stopped at the deadline): only '
                         'then may a cache prune drop entries this run did not use')
    ap.add_argument('cargo_args', nargs=argparse.REMAINDER, help='-- arguments for cargo build')
    a = ap.parse_args()
    t_start = time.time()
    deadline = t_start + a.deadline if a.deadline else None
    if a.mem_limit_gb and os.name == 'posix':
        MEM_LIMIT[0] = int(a.mem_limit_gb * (1 << 30))
    args = a.cargo_args[1:] if a.cargo_args[:1] == ['--'] else a.cargo_args
    if not args:
        args = ['--workspace']
    if a.rerun_failed:
        prev = json.load(open(a.rerun_failed, encoding='utf-8'))
        crates = [f['crate'] for f in prev['failures'] if not f['crate'].startswith('(')]
        args = [x for x in args if x != '--workspace']
        for c in crates:
            args += ['-p', c]
    build_w, test_w = load_weights(a.weights)
    limits = {}
    for item in a.crate_timeout:
        crate, _, secs = item.partition('=')
        if not crate or not secs.isdigit():
            ap.error(f'--crate-timeout {item!r}: expected CRATE=SECONDS')
        limits[crate] = int(secs)
    mem_limits = {}
    for item in a.crate_mem_limit_gb:
        crate, _, gb = item.partition('=')
        try:
            mem_limits[crate] = int(float(gb) * (1 << 30))
        except ValueError:
            ap.error(f'--crate-mem-limit-gb {item!r}: expected CRATE=GB')
        if not crate or mem_limits[crate] <= 0:
            ap.error(f'--crate-mem-limit-gb {item!r}: expected CRATE=GB')
    umbrella = '--workspace' in args
    excluded = {args[i + 1] for i, x in enumerate(args[:-1]) if x == '--exclude'}
    rest = []
    skip = False
    for x in args:
        if skip:
            skip = False
        elif x == '--exclude':
            skip = True
        elif x != '--workspace':
            rest.append(x)
    pkgs = None
    meta = None

    def selected(names):
        if a.select == 'algos':
            return [c for c in names if c.startswith(ALGO_PREFIX)]
        if a.select == 'catalog':
            return [c for c in names if not c.startswith(ALGO_PREFIX)]
        return names

    if a.select != 'all' and '--workspace' not in args and not a.shard:
        ap.error('--select needs --workspace or --shard')
    if a.shard:
        m = re.fullmatch(r'(\d+)/(\d+)', a.shard)
        if not m or not 1 <= int(m.group(1)) <= int(m.group(2)):
            ap.error('--shard expects K/N with 1 <= K <= N')
        k, n = int(m.group(1)), int(m.group(2))
        meta = cargo_metadata(a.cargo)
        names = selected(workspace_members(a.cargo, excluded, meta))
        pkgs, loads = shard_packages(names, k, n, build_w, test_w)
        print(f'[testrun] shard {k}/{n} ({a.select}): {len(pkgs)} of {len(names)} packages; expected load per '
              f'shard (s): ' + ', '.join(f'{x:.0f}' for x in loads), flush=True)
        umbrella = k == 1 and a.select != 'algos'
    elif (a.result_cache or a.select != 'all') and '--workspace' in args and not a.rerun_failed:
        meta = cargo_metadata(a.cargo)
        pkgs = selected(workspace_members(a.cargo, excluded, meta))
        umbrella = a.select != 'algos'
        if a.select != 'all':
            print(f'[testrun] {a.select}: {len(pkgs)} packages', flush=True)
    group = catalog_group(pkgs, a.catalog_extra) if pkgs is not None else []
    keys, cached, algo, done_files, smoke_files = {}, [], {}, {}, {}
    if a.plan_out and not (a.result_cache and pkgs is not None):
        with open(a.plan_out, 'a', encoding='utf-8') as f:
            f.write('build=unknown\n')
        return 0
    if a.result_cache and pkgs is not None:
        os.makedirs(a.result_cache, exist_ok=True)
        options = key_options(a, limits, rest)
        t_key = time.time()
        keys, algo, fresh = result_keys(a.cargo, meta, pkgs, options)
        if not a.result_cache_write_only:
            migrate_records(a.result_cache, legacy_result_keys(a.cargo, meta, pkgs, options), keys, algo, fresh)
        if not a.result_cache_write_only:
            cached = [p for p in pkgs if cached_pass(a.result_cache, p, keys[p])]
            pkgs = [p for p in pkgs if p not in set(cached)]
        print(f'[testrun] result cache: {len(cached)} crate(s) unchanged since a passing run, '
              f'{len(pkgs)} to build and test ({time.time() - t_key:.0f} s to hash the inputs)', flush=True)
        if a.plan_out:
            with open(a.plan_out, 'a', encoding='utf-8') as f:
                f.write(f'build={len(pkgs)}\ncatalog={"yes" if set(group) & set(pkgs) else "no"}\n')
            return 0
        # A crate skipped here does not run its build script, so its C library cache entry is not
        # marked used; tools/ccache_prune.py would drop it and a later run that must build the crate
        # again (new harness, new toolchain) would compile it cold. Mark those entries used.
        ccache = os.environ.get('NEXTSSL_C_CACHE')
        if ccache and cached and os.path.isdir(ccache):
            now = time.time()
            for target in os.listdir(ccache):
                for c in cached:
                    d = os.path.join(ccache, target, c)
                    if os.path.isdir(d):
                        for entry in os.listdir(d):
                            m = os.path.join(d, entry, 'manifest')
                            if os.path.isfile(m):
                                os.utime(m, (now, now))
        # A catalog crate that must run skips the algorithms proven before (KAT_DONE_FILE, kat.rs).
        # The file lives below <workspace>/target: not an input of any key, and inside the directory
        # wasmtime preopens in the container (--dir=/src).
        subset = [k for k in KAT_SUBSET_ENV if os.environ.get(k)]
        if subset:
            print(f'[testrun] per-algorithm cache off: {", ".join(subset)} set (a subset pass proves '
                  f'only that subset)', flush=True)
            algo = {}
        for c in sorted(set(pkgs) & set(algo)):
            ids = [] if a.result_cache_write_only else algo_done(a.result_cache, c, algo[c])
            print(f'[testrun] {c}: {len(ids)} of {len(algo[c])} algorithms unchanged since a passing run, '
                  f'{len(algo[c]) - len(ids)} to smoke and replay', flush=True)
            if ids:
                # Named by the crate key: two runs at once on one checkout (other target or layer)
                # never read each other's list.
                path = os.path.join(meta['workspace_root'], 'target', f'kat-done-{c}-{keys[c][:16]}.txt')
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'w', encoding='utf-8', newline='\n') as f:
                    f.write('\n'.join(ids) + '\n')
                done_files[c] = path
            # Smoke-only proofs (see smoke_cache_file); the whole-crate ones above prove the smoke too.
            sm = [] if a.result_cache_write_only else sorted(set(smoke_done(a.result_cache, c, algo[c])) | set(ids))
            print(f'[testrun] {c}: {len(sm)} of {len(algo[c])} algorithms already smoked with the same inputs, '
                  f'{len(algo[c]) - len(sm)} to smoke', flush=True)
            if sm:
                path = os.path.join(meta['workspace_root'], 'target', f'kat-smoke-done-{c}-{keys[c][:16]}.txt')
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, 'w', encoding='utf-8', newline='\n') as f:
                    f.write('\n'.join(sm) + '\n')
                smoke_files[c] = path
    if pkgs is not None:
        # Windows limits a command line to 32767 characters: split very long package lists. Every chunk is
        # checked (the old loop only split the last one, so the first half of a 3407-crate list stayed too long:
        # WinError 206 on 2026-12-09 when no crate had a cached result).
        # With a deadline: batches of at most BATCH crates, the catalog group last (it links every algorithm):
        # a batch is started only when the time left fits it (below), so cargo is not killed half-way and
        # every finished batch is tested and cached.
        chunks, todo = [], build_sets(pkgs, group, BATCH if deadline is not None else 0)
        while todo:
            c = todo.pop(0)
            if len(c) > 1 and sum(len(p) + 4 for p in c) > 28000:
                # never through the catalog group: it stays whole, at the end of the second half
                cut = min(len(c) // 2, len(c) - len(group)) if set(group) & set(c) else len(c) // 2
                if cut:
                    todo[:0] = [c[:cut], c[cut:]]
                    continue
            chunks.append(c)
        arg_sets = [rest + [y for p in c for y in ('-p', p)] for c in chunks]
    else:
        arg_sets = [args]
    if a.umbrella_features and umbrella:
        feats = [f for f in a.umbrella_features.split(',') if f]
        # The crates above the registry gate the same algorithms with their own features (root's
        # generated modules, the ffi table): enable them together, or the registry lists algorithms
        # the root does not (run 45377985234: "registry and generated root modules differ").
        if 'nextssl-registry/copyleft' in feats:
            feats += ['nextssl/copyleft', 'nextssl-root/copyleft', 'nextssl-ffi/copyleft']
        if 'nextssl-registry/all-heavy' in feats:
            feats += ['nextssl-root/all-heavy', 'nextssl-ffi/all-heavy']
        feats = list(dict.fromkeys(feats))
        # A long shard is split into several cargo calls, and cargo rejects a feature of a package
        # that call does not select (run 45393949691, wasm 1/2): each call gets the features of its
        # own packages. A --workspace call selects every package.
        for i, s in enumerate(arg_sets):
            if '--workspace' in s:
                mine = feats
            else:
                sel = {s[j + 1] for j, x in enumerate(s[:-1]) if x == '-p'}
                mine = [f for f in feats if f.split('/')[0] in sel]
            if mine:
                arg_sets[i] = s + ['--features', ','.join(mine)]
    extra_env = clippy_env(a.cargo) if a.clippy else None
    runner = shlex.split(a.runner)
    os.makedirs(a.out, exist_ok=True)
    t0 = time.time()
    log = open(os.path.join(a.out, 'test-full.log'), 'w', encoding='utf-8', newline='\n')

    brc, binaries, compile_errs = 0, [], collections.OrderedDict()
    build_stopped = False
    last = 0.0
    for n, argv in enumerate(arg_sets):
        if deadline is not None:
            # Start the next batch only if the time left holds as long as the last batch took (at least
            # 60 s) plus a test reserve (a fifth of the deadline); otherwise stop here: the crates not
            # reached are pending (named in the report), not failures, and the next run continues.
            left = deadline - time.time()
            need = max(60.0, last) + (a.deadline / 5 if n else 0)
            if left <= 0 or (n and left < need):
                print(f'[testrun] {len(arg_sets) - n} batch(es) left, {left:.0f} s left < {need:.0f} s needed: '
                      f'stopping the build here (the next run continues from the caches)', flush=True)
                build_stopped = True
                break
        tb = time.time()
        rc, bins, errs, stopped = build(a.cargo, argv, log, a.timings, extra_env, deadline)
        last = time.time() - tb
        build_stopped = build_stopped or stopped
        brc = brc or rc
        binaries += bins
        for c, e in errs.items():
            compile_errs.setdefault(c, []).extend(e)
    t_build = time.time() - t0
    if pkgs is not None:
        # Catalog crates built only to keep the group whole passed before with the same key: not tested again.
        binaries = [b for b in binaries if b['crate'] not in cached]
    if build_stopped:
        brc = brc or 1
        # Every selected crate without a test binary was not reached: reported, never silent.
        built_now = {b['crate'] for b in binaries}
        wanted = pkgs if pkgs is not None else [args[i + 1] for i, x in enumerate(args[:-1]) if x == '-p']
        if not wanted:
            compile_errs['(build)'] = [('deadline', f'the build was stopped at the {a.deadline} s deadline')]
        for p in wanted:
            if p not in built_now and p not in compile_errs:
                compile_errs[p] = [('deadline', f'not built: the build was stopped at the {a.deadline} s deadline')]
    elif a.complete_marker:
        with open(a.complete_marker, 'w', encoding='utf-8') as f:
            f.write(f'build ended with exit status {brc}\n')
    if a.timings:
        for root, _, files in os.walk(os.environ.get('CARGO_TARGET_DIR', 'target')):
            if 'cargo-timing.html' in files:
                import shutil
                shutil.copy(os.path.join(root, 'cargo-timing.html'), os.path.join(a.out, 'cargo-timing.html'))
                break
    print(f'[testrun] build exit {brc} in {t_build:.0f} s: {len(binaries)} test binaries, '
          f'{len(compile_errs)} crate(s) did not compile', flush=True)

    # List every binary's tests (in parallel; listing is cheap but wasm start-up is not).
    jobs = []
    per = collections.OrderedDict((c, list(e)) for c, e in compile_errs.items())
    failed_tests = collections.defaultdict(list)
    ignored = []
    # Listing starts the module, so wasmtime compiles it first: a module that holds the whole catalog (over 100 MB)
    # takes minutes and gigabytes. wasmtime uses every core for one module, so these are listed one after another:
    # four at a time ran into every limit with no output (runs 48837957422 and 51533721018, wasm 1/2).
    limit = max(300, a.timeout)
    big = {b['exe'] for b in binaries if runner and os.path.getsize(b['exe']) >= 64 << 20}
    found = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        small = [b for b in binaries if b['exe'] not in big]
        found.update(zip((b['exe'] for b in small), ex.map(lambda b: list_tests(b, runner, limit), small)))
    for b in binaries:
        if b['exe'] in big:
            t = time.time()
            found[b['exe']] = list_tests(b, runner, limit)
            print(f"[testrun] listed {os.path.basename(b['exe'])} ({os.path.getsize(b['exe']) >> 20} MB) "
                  f"in {time.time() - t:.0f} s", flush=True)
    listed = [(b, found[b['exe']]) for b in binaries]
    for b, (names, ign, out) in listed:
        if names is None:
            per.setdefault(b['crate'], []).append(('crash', f"{b['target']} ({b['kind']}): listing the tests failed"))
            log.write(f"### list {b['crate']} {b['exe']}\n{out or '(no output: killed by the time limit or a crash)'}\n")
            continue
        ignored += [(b['crate'], n) for n in ign]
        for n in names:
            jobs.append((b, n))
    # Longest first (times from the weights file), so a slow signature test does not start last and
    # hold the run alone at the end. Unknown tests count as slow and also start early.
    known = sorted(test_w.values())
    slow = known[int(len(known) * 0.9)] if known else 0.0
    jobs.sort(key=lambda j: -test_w.get((j[0]['crate'], j[1]), slow))
    lim_text = (f'limit max({a.min_timeout}, {a.timeout_factor:g} x known time) up to {a.timeout} s'
                if a.timeout_factor else f'limit {a.timeout} s each')
    print(f'[testrun] {len(jobs)} tests in {len(binaries)} binaries; running {a.jobs} at a time, {lim_text}; '
          f'{len(ignored)} marked #[ignore] in the source, not run', flush=True)

    def limit_of(crate, name):
        if crate in limits:
            return limits[crate]
        w = test_w.get((crate, name))
        if not a.timeout_factor or w is None:
            return a.timeout
        return int(min(a.timeout, max(a.min_timeout, a.timeout_factor * w)))

    t1 = time.time()
    times = []
    counts = collections.Counter()
    lock = threading.Lock()
    done = [0]

    # Record each crate's pass as soon as its last test passed (owner rule 2026-12-07): a run that is
    # cancelled, killed or stopped by the job limit keeps every crate it finished (run 47675660587 lost
    # all of asan 3/3 and linux-arm64 1/3 because passes were written only at the very end).
    left = collections.Counter(b['crate'] for b, _ in jobs)
    early = set()

    def record_pass(p):
        run_id = os.environ.get('GITHUB_RUN_ID', 'local')
        tmp = cache_file(a.result_cache, p) + '.tmp'
        with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
            f.write(f'{keys[p]}\nrun {run_id} {time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}\n')
        os.replace(tmp, cache_file(a.result_cache, p))
        # The crate passed: every algorithm either ran and passed now or was proven before with the
        # same key, so all current algorithm keys are recorded.
        if p in algo:
            tmp = algo_cache_file(a.result_cache, p) + '.tmp'
            with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
                json.dump(algo[p], f, sort_keys=True, indent=0)
            os.replace(tmp, algo_cache_file(a.result_cache, p))
            write_smoke(a.result_cache, p, list(algo[p]), algo[p])

    def crate_done(crate):
        """Called under `lock` after each test; records the crate once all its tests passed."""
        left[crate] -= 1
        if left[crate] == 0 and keys and crate in keys and crate not in per and (brc == 0 or compile_errs):
            record_pass(crate)
            early.add(crate)

    def one(job):
        b, name = job
        try:
            one_test(job)
        finally:
            with lock:
                crate_done(b['crate'])

    def one_test(job):
        b, name = job
        env, run = env_for(b), runner
        for var, path in (('KAT_DONE_FILE', done_files.get(b['crate'])),
                          ('KAT_SMOKE_DONE_FILE', smoke_files.get(b['crate']))):
            if path:
                env = dict(env, **{var: path})
                # wasmtime passes no host environment to the module unless told to.
                if run and os.path.basename(run[0]).startswith('wasmtime') and len(run) >= 2:
                    run = run[:2] + ['--env', f'{var}={path}'] + run[2:]
        if deadline is not None and time.time() >= deadline:
            with lock:
                done[0] += 1
                counts['not run'] += 1
                per.setdefault(b['crate'], []).append(
                    ('deadline', f'not run: the {a.deadline} s deadline was reached before this test started'))
                failed_tests[b['crate']].append(name)
            return
        cmd = run + [b['exe'], '--exact', name, '--test-threads', '1', '--nocapture']
        full = limit = limit_of(b['crate'], name)
        if deadline is not None:
            limit = max(1, min(limit, int(deadline + a.deadline_grace - time.time())))
        rc, out, secs, timed_out = run_proc(cmd, b['dir'], env, limit, mem_limits.get(b['crate']))
        if timed_out and limit < full:
            # Cut short by the deadline, not a hang of its own.
            with lock:
                done[0] += 1
                counts['not run'] += 1
                per.setdefault(b['crate'], []).append(
                    ('deadline', f'stopped after {limit} s at the {a.deadline} s deadline (its own limit is {full} s)'))
                failed_tests[b['crate']].append(name)
            return
        lines = out.splitlines()
        ran_one = any(re.match(r'^test result: ok\. 1 passed', ln) for ln in lines)
        # A sanitizer that recovers (the ASan layer) lets the test pass; any report still fails it.
        reported = 'runtime error:' in out or 'Sanitizer:' in out
        iss = [] if (rc == 0 and not timed_out and ran_one and not reported) else issues_of(lines, rc, timed_out, limit, ran_one)
        # Per-algorithm smoke passes, kept even when the test failed (see smoke_cache_file). A sanitizer
        # report does not name its algorithm, so a test with one records nothing.
        ok_ids = [] if (reported or b['crate'] not in algo or not keys) else \
            re.findall(r'^\[smoke-ok\] (\S+)$', out, re.M)
        with lock:
            if ok_ids:
                write_smoke(a.result_cache, b['crate'], ok_ids, algo[b['crate']])
            done[0] += 1
            times.append((secs, b['crate'], name))
            if iss:
                kind = 'hung' if timed_out else 'failed'
                counts[kind] += 1
                per.setdefault(b['crate'], []).extend(iss)
                failed_tests[b['crate']].append(name)
                log.write(f"### {b['crate']} :: {name} ({b['target']}) exit {rc}{' TIMEOUT' if timed_out else ''} {secs:.1f} s\n")
                log.write(out[-200_000:] + '\n')
                print(f"[testrun] FAIL {b['crate']} :: {name}: {iss[0][0]}: {iss[0][1][:700]}", flush=True)
            else:
                counts['passed'] += 1
            if done[0] % 200 == 0:
                print(f"[testrun] {done[0]}/{len(jobs)} done ({counts['passed']} passed) "
                      f"{time.time() - t1:.0f} s", flush=True)

    # Heavy tests (known time >= --heavy-secs) run one after another on one worker while the other
    # workers take the light ones: four heavy tests at once exhausted the runner's memory.
    heavy = [j for j in jobs if (a.heavy_secs and test_w.get((j[0]['crate'], j[1]), 0.0) >= a.heavy_secs)
             or j[0]['crate'] in mem_limits]
    hset = {id(j) for j in heavy}
    light = [j for j in jobs if id(j) not in hset]
    if heavy:
        print(f'[testrun] {len(heavy)} heavy test(s) (known time >= {a.heavy_secs:g} s or own memory limit) '
              'in up to 2 lanes (tests with their own memory limit one at a time)',
              flush=True)
    # Two heavy lanes (run 47675660587: one lane ran 2500 s of slow but small signature tests one after
    # another while the light tests had finished after 2 minutes). Memory is the reason for the lane, so
    # tests with their own memory limit still run one at a time (mem_lock), longest first.
    heavy_q = collections.deque(heavy)
    mem_lock = threading.Lock()

    def heavy_lane():
        while True:
            with lock:
                if not heavy_q:
                    return
                j = heavy_q.popleft()
            if j[0]['crate'] in mem_limits:
                with mem_lock:
                    one(j)
            else:
                one(j)

    lanes = min(2, a.jobs - 1, len(heavy)) if heavy and a.jobs > 1 else 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        hs = [ex.submit(heavy_lane) for _ in range(lanes)]
        if heavy and a.jobs == 1:
            light = heavy + light
        list(ex.map(one, light))
        for h in hs:
            h.result()
    t_test = time.time() - t1

    failures = []
    kinds = collections.Counter()
    for crate, iss in per.items():
        kept, dropped, total = fold(iss, a.max_per_algo)
        for k in {i['kind'] for i in kept}:
            kinds[k] += 1
        failures.append({'crate': crate, 'tests': failed_tests.get(crate, []), 'issues': kept,
                         'distinct_not_shown': dropped, 'raw_issues': total})
    failures.sort(key=lambda f: f['crate'])
    sanitizer_groups(failures, a.out)
    times.sort(reverse=True)
    # Record the passes: a crate that produced test binaries, has no issue of any kind, and whose build
    # either succeeded or failed only in crates that are named (an unexplained build failure records nothing).
    recorded = 0
    if keys and (brc == 0 or compile_errs):
        built = {b['crate'] for b in binaries}
        bad = {f['crate'] for f in failures}
        for p in pkgs:
            if p in built and p not in bad:
                if p not in early:
                    record_pass(p)
                recorded += 1
            elif os.path.exists(cache_file(a.result_cache, p)):
                os.remove(cache_file(a.result_cache, p))
        print(f'[testrun] result cache: recorded {recorded} passing crate(s)', flush=True)
    r = {
        'build_command': ' '.join([a.cargo, 'build', '--tests', '--keep-going'] + args),
        'build_exit_status': brc,
        'seconds': round(time.time() - t0),
        'build_seconds': round(t_build),
        'test_seconds': round(t_test),
        'jobs': a.jobs,
        'timeout': a.timeout,
        'test_binaries': len(binaries),
        'tests_run': len(jobs),
        'tests_passed': counts['passed'],
        'tests_failed': counts['failed'],
        'tests_hung': counts['hung'],
        'tests_not_run_deadline': counts['not run'],
        'build_stopped_at_deadline': build_stopped,
        'tests_ignored': len(ignored),
        'ignored': [{'crate': c, 'test': n} for c, n in sorted(ignored)],
        'crates_not_compiled': len(compile_errs),
        'failing_crates': len(failures),
        'failing_crates_by_kind': dict(kinds.most_common()),
        'crates_cached': len(cached),
        'cached_crates': cached,
        'max_issues_per_algo': a.max_per_algo,
        'failures': failures,
        'slowest': [{'seconds': round(s, 1), 'crate': c, 'test': n} for s, c, n in times[:30]],
    }
    # Pending = crates whose only issue is the deadline (not built or not run in this batch): named in the
    # report and as a warning, not a failure; the caches carry the progress and the next run continues.
    # Any other issue (compile error, failed/hung/crashed test, unexplained cargo failure) fails the run.
    pending = [f['crate'] for f in failures if f['issues'] and all(i['kind'] == 'deadline' for i in f['issues'])]
    real = [f for f in failures if f['crate'] not in pending]
    unexplained = brc != 0 and not build_stopped and not compile_errs
    r['pending_crates'] = pending
    r['failing_crates'] = len(real)
    r['ok'] = (not unexplained and not real and counts['failed'] == 0 and counts['hung'] == 0
               and r['tests_passed'] + counts['not run'] == r['tests_run'])
    if pending:
        msg = (f'{len(pending)} crate(s) pending: not built or not run before the {a.deadline} s deadline; '
               f'the next run continues from the caches')
        print(f'[testrun] {msg}', flush=True)
        if os.environ.get('GITHUB_ACTIONS'):
            print(f'::warning title=testrun incomplete::{msg}', flush=True)
    log.close()
    md = markdown(r)
    with open(os.path.join(a.out, 'test-summary.md'), 'w', encoding='utf-8', newline='\n') as f:
        f.write(md)
    with open(os.path.join(a.out, 'test-failures.json'), 'w', encoding='utf-8', newline='\n') as f:
        json.dump(r, f, indent=1, ensure_ascii=False)
    with open(os.path.join(a.out, 'test-times.tsv'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('seconds\tcrate\ttest\n')
        for s, c, n in times:
            f.write(f'{s:.2f}\t{c}\t{n}\n')
    step = os.environ.get('GITHUB_STEP_SUMMARY')
    if step:
        with open(step, 'a', encoding='utf-8') as f:
            f.write(md if len(md) < 900_000 else md[:900_000] + '\n… truncated; see the test-report artifact\n')
    print(f"[testrun] {r['tests_run']} tests: {r['tests_passed']} passed, {r['tests_failed']} failed, "
          f"{r['tests_hung']} hung, {r['tests_not_run_deadline']} not run (deadline), {r['tests_ignored']} "
          f"#[ignore]; {r['crates_not_compiled']} crate(s) not compiled; "
          f"{r['failing_crates']} failing crate(s), {len(r['pending_crates'])} pending; build {r['build_seconds']} s, tests {r['test_seconds']} s; "
          f"report in {a.out}", flush=True)
    return 0 if r['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
