#!/usr/bin/env python3
"""Fast test, two gated stages, ALL algorithms.

Stage 1 BUILD (every target, --keep-going so every error shows in one pass):
  linux  clippy -D warnings, whole workspace, all targets    (Docker, CI image nextssl-test:ci)
  wasm   cargo build --target wasm32-wasip1, whole workspace (Docker, CI image)
  msvc   clippy -D warnings, whole workspace                 (this Windows host)
  (macOS cannot run here; CI's macos job covers it.)
If ANY target has a failing crate, the run stops here: summary, exit 1, no tests.

Stage 2 TEST (only when stage 1 is clean on every target):
  smoke  one round trip per algorithm through the registry (linux), no published-KAT replay.
The full suite (docker/test.sh: all KATs, ASan, Miri, fuzz, wasm tests) comes after this.

  python tools/fasttest.py                    # stage 1 on all targets, then stage 2
  python tools/fasttest.py --targets linux    # stage 1 on a subset of targets (then stage 2 if clean)
  python tools/fasttest.py -p ace -p mars     # re-check a fix on explicit ids (not a replacement for the full pass)
  python tools/fasttest.py --build-image      # (re)build nextssl-test:ci from git HEAD first

Speed: the source tree is streamed into the container as a tar (no bind mount: reading thousands of small files
from the Windows drive was the bottleneck). Target caches: Docker volumes nsl-target / nsl-wasm-target.
Output: target/fasttest-summary.txt (one line per failure) and target/fasttest-<target>.log.
"""
import argparse, io, json, os, pathlib, re, subprocess, sys, tarfile, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
IMAGE = 'nextssl-test:ci'
IMAGE_MAC = 'nextssl-test:macos'  # docker/Dockerfile.macos: IMAGE + Zig + cargo-zigbuild
SKIP = ('algos_parked/', 'collection/', 'target/', 'docs/p2/')


def source_files():
    out = subprocess.run(['git', 'ls-files', '-c', '-o', '--exclude-standard', '-z'], cwd=ROOT,
                         capture_output=True).stdout.decode().split('\0')
    return [f for f in out if f and not f.startswith(SKIP) and (ROOT / f).is_file()]


_EXEC = None


def exec_files():
    """Paths git records as executable (mode 100755): a tar made on Windows has no exec bits, so scripts such
    as tools/clang-ubsan-report (the asan layer's CC) failed with Permission denied (2026-12-09)."""
    global _EXEC
    if _EXEC is None:
        out = subprocess.run(['git', 'ls-files', '-s', '-z'], cwd=ROOT, capture_output=True).stdout.decode()
        _EXEC = {e.split('\t', 1)[1] for e in out.split('\0') if e.startswith('100755 ')}
    return _EXEC


def stream_tar(proc_stdin, files, gone=()):
    # Directories go in first with their own mtime: otherwise tar -x creates them with the current time,
    # and every build script with `rerun-if-changed=<dir>` (upstream/, compat/) reran on every run, so
    # every crate recompiled although nothing had changed.
    dirs = sorted({str(pathlib.PurePosixPath(f).parent) for f in files} - {'.'})
    dirs = sorted({p for d in dirs for p in [d] + [str(x) for x in pathlib.PurePosixPath(d).parents if str(x) != '.']})
    # Each directory directly followed by everything inside it: GNU tar sets a directory's mtime when the
    # next member lies outside it, so a later file inside would bump the mtime again.
    entries = sorted(set(dirs) | set(files), key=lambda p: pathlib.PurePosixPath(p).parts)
    with tarfile.open(fileobj=proc_stdin, mode='w|') as t:
        ex = exec_files()
        for f in entries:
            info = t.gettarinfo(str(ROOT / f), arcname=f)
            if info.isfile():
                info.mode = 0o755 if f in ex else 0o644
                if f in ex:
                    # A Windows checkout may give a script CRLF endings: `#!/bin/bash<CR>` then fails with
                    # "No such file or directory" (tools/clang-ubsan-report, 2026-12-09). Scripts go in as LF.
                    data = (ROOT / f).read_bytes().replace(b'\r\n', b'\n')
                    info.size = len(data)
                    t.addfile(info, io.BytesIO(data))
                    continue
                with open(ROOT / f, 'rb') as fh:
                    t.addfile(info, fh)
            else:
                info.mode = 0o755
                t.addfile(info)
        if gone:
            data = ''.join(g + '\n' for g in gone).encode()
            info = tarfile.TarInfo('.nsl-delete')
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    proc_stdin.close()


def src_sync(vol, files, image):
    """Incremental source sync (2026-12-09: streaming all 133k files into each container took 5 min per run).
    The tree is kept in the target volume's `src/` folder, mounted at /work (same path, so no rebuild). The
    host remembers what it sent (target/fasttest-src-<vol>.json) and a token the container writes after a
    good extract; when both match only changed files (mtime/size) go in the tar, plus a delete list.
    Returns (files to send, deleted paths, new token, manifest to save, full)."""
    state, ex = {}, exec_files()
    for f in files:
        st = os.stat(ROOT / f)
        state[f] = [st.st_mtime_ns, st.st_size, f in ex]
    man = ROOT / 'target' / f'fasttest-src-{vol}.json'
    have = subprocess.run(['docker', 'run', '--rm', '-v', f'{vol}:/t', image, 'sh', '-c',
                           'mkdir -p /t/src && cat /t/src/.nsl-src-token 2>/dev/null'],
                          capture_output=True, text=True).stdout.strip()
    prev = {}
    try:
        old = json.loads(man.read_text())
        if have and old.get('token') == have:
            # entries written before the exec bit was recorded count as not executable
            prev = {k: (v if len(v) == 3 else v + [False]) for k, v in old['files'].items()}
    except (OSError, ValueError, KeyError):
        pass
    token = f'{os.getpid()}-{time.time_ns()}'
    if not prev:
        return files, [], token, {'token': token, 'files': state}, True
    send = [f for f in files if prev.get(f) != state[f]]
    gone = sorted(set(prev) - set(state))
    return send, gone, token, {'token': token, 'files': state}, False


def crate_of(d):
    return re.search(r'name = "([^"]+)"', (ROOT / d / 'Cargo.toml').read_text()).group(1)


def id_of(d):
    return re.search(r'^id\s*=\s*"([^"]+)"', (ROOT / d / 'algo.toml').read_text(), re.M).group(1)


def dir_of_id(i):
    hits = list(ROOT.glob(f'algos/*/*/{i}/Cargo.toml'))
    if len(hits) != 1:
        sys.exit(f'unknown algorithm id: {i}')
    return hits[0].parent.relative_to(ROOT).as_posix()


def build_failures(log):
    lines = log.splitlines()
    first = {}
    for l in lines:
        m = re.match(r'(?:warning|error): (nextssl-algo-[a-z0-9-]+)@[^:]+: (.*)', l)
        if m and m.group(1) not in first and re.search(r'error[: ]|fatal error|undefined|panicked', m.group(2)):
            first[m.group(1)] = re.sub(r'^\S*?:\d+:\d+: ', '', m.group(2))[:160]
    cur = None
    for l in lines:
        if re.match(r'^error(\[E\d+\])?: ', l) and not l.startswith(('error: could not compile',
                                                                       'error: failed to run custom build')):
            cur = l
        m = re.match(r'^\s+--> (algos[/\\][^:]+)', l)
        if cur and m:
            d = '/'.join(m.group(1).replace('\\', '/').split('/')[:4])
            if (ROOT / d / 'Cargo.toml').is_file():
                first.setdefault(crate_of(d), cur[:160])
            cur = None
    for i, l in enumerate(lines):
        m = re.search(r"panicked at (algos[/\\][^:]+)", l)
        if m and i + 1 < len(lines):
            d = '/'.join(m.group(1).replace('\\', '/').split('/')[:4])
            if (ROOT / d / 'Cargo.toml').is_file():
                first.setdefault(crate_of(d), 'build.rs panicked: ' + lines[i + 1].strip()[:140])
    failed = set(re.findall(r'failed to run custom build command for `([a-z0-9-]+)', log))
    failed |= set(re.findall(r"could not compile `([a-z0-9-]+)`", log))
    rows = [f'{c}: {first.get(c, "(see log)")}' for c in sorted(failed)]
    bad_exit = [e for e in re.findall(r'^__EXIT__ (\d+)$', log, re.M) if e != '0']
    if bad_exit and not rows:
        errs = [l for l in lines if l.startswith('error')][:2]
        rows.append('command failed: ' + (' | '.join(errs)[:160] if errs else 'see log'))
    return rows


def smoke_failures(log):
    rows = [l.strip()[len('SMOKE FAIL '):][:180] for l in log.splitlines() if l.strip().startswith('SMOKE FAIL ')]
    if 'test result:' not in log:
        started = re.findall(r'^smoke (\S+)$', log, re.M)
        rows.append(f'{started[-1] if started else "?"}: process crashed (see log)')
    elif 'test result: FAILED' in log and not rows:
        rows.append('test failed (see log)')
    return rows


WASM_ENV = ('export CC_wasm32_wasip1=clang AR_wasm32_wasip1=llvm-ar '
            'CFLAGS_wasm32_wasip1="-isystem /usr/include/wasm32-wasi" CXX_wasm32_wasip1=clang++ '
            'CXXFLAGS_wasm32_wasip1="-isystem /usr/include/wasm32-wasi/c++/v1 -isystem /usr/include/wasm32-wasi"; ')


# Owner rule: a run uses at most --mem-gb of RAM in total (default 10). Each target gets a share; a Docker
# target is hard-capped with --memory (no swap), and every target runs at most one cargo job per GB of its
# share, which bounds rustc/cc memory on the host (msvc) too.
BUDGET = {}
# Most jobs (a C file, a small glue crate) need a few hundred MB; only the workspace-wide links need GBs, and
# an OOM-killed link is retried with LOW_JOBS. So 2 jobs per GB keeps the CPU busy inside the same cap.
JOBS_PER_GB = 2


def share(t):
    return BUDGET.get(t, 3)


def jobs_of(t):
    return max(1, share(t) * JOBS_PER_GB)


OOM = 'signal: 9 (SIGKILL)'
# rust-lld prints OOM; gcc's collect2 prints 'ld terminated with signal 9 [Killed]' (linux gate, 2026-12-09)
# a killed rustc prints 'signal: 9, SIGKILL'; a killed cargo leaves 'Killed' and exit 137 (linux gate, 2026-12-09)
OOM_MARKS = (OOM, 'terminated with signal 9', 'SIGKILL', '__EXIT__ 137')


def oom_in(text):
    # A killed cargo inside docker/test.sh (wasm: `cargo build ... || WASM_FAIL=1`) leaves only bash's 'Killed'
    # line; its exit status 137 is swallowed (wasm gate, 2026-12-12: rustc of nextssl-root at the 3 GB cap).
    return any(m in text for m in OOM_MARKS) or '\nKilled\n' in text.replace('\r', '')

LOW_JOBS = 2
# Targets whose LOW_JOBS retry was OOM-killed too: a workspace-wide link (registry, root, compose, nextssl link
# every algorithm) needs more than the target's share. After the parallel stage they are built again, one at a
# time, with the whole --mem-gb budget (the total stays within the budget; their compiles are cached, so only
# the links run). 2026-12-09: the linux and wasm shares failed the gate on exactly these links.
SOLO = []

# Owner rule: no run longer than 40 minutes. The deadline is enforced here (a watchdog stops this run's
# containers, the run reports it and cleans up) and inside every container (`timeout`), never by an outside
# `timeout` that kills this process without cleanup.
DEADLINE_MIN = 38
DEADLINE = time.time() + DEADLINE_MIN * 60
DEADLINE_HIT = []
RUN_LABEL = f'nextssl-fasttest={os.getpid()}'
_SEQ = __import__('itertools').count()


def shq(s):
    return "'" + s.replace("'", "'\\''") + "'"


def stop_own_containers():
    ids = subprocess.run(['docker', 'ps', '-aq', '--filter', f'label={RUN_LABEL}'], capture_output=True,
                         text=True).stdout.split()
    if ids:
        subprocess.run(['docker', 'rm', '-f'] + ids, capture_output=True)
    return len(ids)


def start_watchdog():
    import threading

    def run():
        while time.time() < DEADLINE:
            time.sleep(5)
        print(f'DEADLINE: {DEADLINE_MIN} min reached, stopping this run\'s containers', flush=True)
        stop_own_containers()
    threading.Thread(target=run, daemon=True).start()


EXTRA_ENV = {}  # extra -e VAR=value for every container (e.g. SMOKE_JOBS in local mode)
# Debug info is most of a debug target dir (1924 crates x 2 Docker targets reached 208 GB and filled D:).
# The gate compiles and links the same code without it; set for every container and the msvc host build.
NO_DEBUGINFO = {'CARGO_PROFILE_DEV_DEBUG': '0', 'CARGO_PROFILE_TEST_DEBUG': '0',
                # as CI (platform.yml): no incremental data (15 GB in target/debug/incremental on this host)
                'CARGO_INCREMENTAL': '0'}
# C library cache (crates/nextssl-cbuild, as in CI): a library whose inputs match bit for bit is reused
# instead of recompiled when a build script reruns (Cargo.toml edits, flag changes, a deleted target dir).
# It lives on D: outside Docker's disk image, one folder per platform (owner decision 2026-12-06), so the
# target volumes can be deleted at any time and the cache size is visible from Windows. Only this cache
# is bind-mounted: a cargo target dir (millions of small files) on a Windows mount is far too slow.
C_CACHE_ROOT = pathlib.Path(os.environ.get('NEXTSSL_CACHE_ROOT', 'D:/Dev/nextssl-cache'))
C_CACHE_DIR = {'linux': 'linux', 'smoke': 'linux', 'wasm': 'wasm', 'macos': 'macos', 'msvc': 'msvc', 'asan': 'asan'}
C_CACHE_HOST = str(C_CACHE_ROOT / 'msvc')
MIN_FREE_GB = 40  # refuse to start when D: (Docker disk and target/) has less free space than this


def check_disk():
    import shutil
    free = shutil.disk_usage(ROOT.anchor).free / 2**30
    if free < MIN_FREE_GB:
        sys.exit(f'only {free:.0f} GB free on {ROOT.anchor} (need {MIN_FREE_GB}); free space first, nothing started')
    print(f'disk: {free:.0f} GB free on {ROOT.anchor}', flush=True)


# Docker disk guard (owner, 2026-12-09): docker_data.vhdx had grown to 145.5 GB (volumes 120.5 GB, images
# 12.0 GB). Cargo never deletes the outputs of an old crate hash, and the vhdx grows but never shrinks on its
# own. Every run first deletes the files no build has read for STALE_DAYS (atime, relatime: updated at most
# daily), which are the outputs of old crate hashes. Only if a volume is still over its hard cap does it lose
# the least recently read files until it is at 90 % of the cap (cargo rebuilds them). The caps are the measured
# working sets (2026-12-09: nsl-target 29.8 GB, nsl-wasm-target 29.7 GB) plus room: a cap below the working set
# makes every run a rebuild. Over VHDX_MAX_GB nothing starts.
DOCKER_VHDX = pathlib.Path(os.environ.get('NEXTSSL_DOCKER_VHDX', 'D:/Dev/Docker/wsl/disk/docker_data.vhdx'))
VHDX_MAX_GB = 125
STALE_DAYS = 7
# 2026-12-19: nsl-wasm-target 36 -> 44. It holds two builds (wasm32-unknown-unknown release module + wasm32-wasip1
# debug tests, ~3700 crates each); at 36 GB the LRU prune removed the release build's base crates (libc, ...) and
# every following wasm gate rebuilt ~3700 crates and hit the 38 min deadline (gates 6-8).
VOLUME_CAP_GB = {'nsl-target': 36, 'nsl-wasm-target': 44, 'nsl-asan-target': 24, 'nsl-miri-target': 8,
                 'nsl-cargo': 3, 'nsl-cargo-reg': 3}  # sum 118 GB; asan/miri volumes exist only when used


def check_vhdx():
    if DOCKER_VHDX.is_file():
        gb = DOCKER_VHDX.stat().st_size / 2**30
        if gb > VHDX_MAX_GB:
            sys.exit(f'Docker disk image {DOCKER_VHDX} is {gb:.1f} GB (limit {VHDX_MAX_GB}); '
                     'prune the volumes and compact it first, nothing started')
        print(f'docker disk: {gb:.1f} GB of {VHDX_MAX_GB} GB', flush=True)


def cap_volumes():
    """Each nsl-* volume to at most its VOLUME_CAP_GB (see above); prints every volume's size and the sum."""
    have = set(subprocess.run(['docker', 'volume', 'ls', '-q'], capture_output=True, text=True).stdout.split())
    total = 0
    for vol, cap in VOLUME_CAP_GB.items():
        if vol not in have:
            continue
        # Size in MB; stale files go first, then over the cap the least recently read until 90 % of the cap.
        # /v/src is the synced source tree (its state is kept on the host), so it is never pruned.
        # Target dirs hold no names with spaces or newlines, so one path per line is safe here.
        script = f'cap=$(({cap} * 1024))\nfind /v -path /v/src -prune -o -type f -atime +{STALE_DAYS} -delete\n' + r'''
used=$(du -sm /v | cut -f1); echo "before $used"
if [ "$used" -gt "$cap" ]; then
  need=$(( (used - cap * 9 / 10) * 1024 ))
  find /v -path /v/src -prune -o -type f -printf '%A@ %k %p\n' | sort -n |
    awk -v need="$need" '{ if (sum >= need) exit; sum += $2; sub(/^[^ ]+ [^ ]+ /, ""); print }' |
    xargs -d '\n' -r rm -f
  find /v -mindepth 1 -type d -empty -delete
fi
echo "after $(du -sm /v | cut -f1)"
'''
        r = subprocess.run(['docker', 'run', '--rm', '-v', f'{vol}:/v', IMAGE, 'sh', '-c', script],
                           capture_output=True, text=True)
        sizes = dict(ln.split() for ln in r.stdout.splitlines() if ln.startswith(('before', 'after')))
        before, after = int(sizes.get('before', 0)), int(sizes.get('after', 0))
        total += after
        note = f', pruned {(before - after) / 1024:.1f} GB' if before > after else ''
        print(f'volume {vol}: {after / 1024:.1f} GB of {cap} GB{note}', flush=True)
        if r.returncode:
            sys.exit(f'could not measure or prune volume {vol}: {r.stderr.strip()[-300:]}')
    print(f'volumes: {total / 1024:.1f} GB of {sum(VOLUME_CAP_GB.values())} GB', flush=True)


# Errors that mean the build environment itself is broken (stop the container at once).
ENV_FATAL = re.compile(r'failed to find tool|failed to start: Permission denied|bad interpreter|'
                       r'command not found: (cc|clang|gcc)')


def in_docker(cmd, vol, files, t, jobs=None, image=IMAGE, extra=()):
    """Run `cmd` in /work inside the CI image, with the source tree streamed in as a tar.

    Several workspace-wide links (nextssl-ffi, the api/kat tests: every algorithm in one binary) can run at
    once and together exceed the memory cap; the kernel then kills a linker (SIGKILL). The same command is
    then run once more with LOW_JOBS jobs: everything already built is cached, so only the remaining links
    run, and the second run's log replaces the first (a real error shows up again there)."""
    # The container ends itself at the run deadline even if this process is killed hard (on Windows a
    # `timeout` from Git Bash terminates python without running `finally`: 2026-12-09 a container was left).
    left = max(60, int(DEADLINE - time.time()))
    send, gone, token, manifest, wipe = src_sync(vol, files, image)
    print(f'  [{t}] source sync: {"full, " if wipe else ""}{len(send)} file(s) sent, {len(gone)} deleted', flush=True)
    full = ((f'find /work -mindepth 1 -delete && ' if wipe else '') +
            'tar -xf - -C /work && cd /work && '
            'if [ -f .nsl-delete ]; then tr "\\n" "\\0" < .nsl-delete | xargs -0 rm -f; rm -f .nsl-delete; fi && '
            f'printf %s {token} > .nsl-src-token && timeout -s KILL {left} sh -c {shq(cmd)}')
    gb = share(t)
    name = f'nsl-gate-{t}-{os.getpid()}-{next(_SEQ)}'
    p = subprocess.Popen(['docker', 'run', '--rm', '-i', '--name', name, '--label', RUN_LABEL,
                          f'--memory={gb}g', f'--memory-swap={gb}g',
                          '-e', f'CARGO_BUILD_JOBS={jobs or jobs_of(t)}',
                          *[x for k, v in {**NO_DEBUGINFO, **EXTRA_ENV}.items() for x in ('-e', f'{k}={v}')],
                          '-v', 'nsl-cargo:/usr/local/cargo/registry',
                          '-v', f'{vol}:/tmp/target', '-e', 'CARGO_TARGET_DIR=/tmp/target',
                          '--mount', f'type=volume,src={vol},dst=/work,volume-subpath=src',
                          '-v', f'{C_CACHE_ROOT / C_CACHE_DIR.get(t, t)}:/ccache', '-e', 'NEXTSSL_C_CACHE=/ccache',
                          *extra, image, 'sh', '-c', full],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    stream_tar(p.stdin, send, gone)
    (ROOT / 'target' / f'fasttest-src-{vol}.json').write_text(json.dumps(manifest))
    # Read line by line into target/fasttest-<t>.live.log (progress is visible while it runs). An OOM-killed
    # link stops this container at once (the retry starts now, not after every other job has finished).
    live = ROOT / 'target' / f'fasttest-{t}.live.log'
    live.parent.mkdir(exist_ok=True)
    lines, oom, env_err = [], False, ''
    with open(live, 'a', encoding='utf-8') as lf:
        lf.write(f'--- {time.strftime("%H:%M:%S")} {name} jobs={jobs or jobs_of(t)}\n')
        for raw in p.stdout:
            line = raw.decode(errors='replace')
            lines.append(line)
            lf.write(line)
            lf.flush()
            if jobs is None and not oom and oom_in(line):
                oom = True
                print(f'  {t}: a linker hit the {gb} GB cap ({OOM}); stopping {name} now', flush=True)
                subprocess.run(['docker', 'stop', '-t', '2', name], capture_output=True)
            # Not on `warning: <crate>: ...` lines: cargo replays a cached build script's warnings on every
            # run, so an old warning would stop every later run (2026-12-09).
            if not env_err and not line.lstrip().startswith('warning:') and ENV_FATAL.search(line):
                # The toolchain itself cannot run (missing or non-executable compiler wrapper): every crate
                # would fail the same way, so stop now instead of building on for many minutes (2026-12-09).
                env_err = line.strip()
                print(f'  {t}: environment error, stopping {name} now: {env_err[:300]}', flush=True)
                subprocess.run(['docker', 'stop', '-t', '2', name], capture_output=True)
    p.wait()
    out = ''.join(lines)
    if env_err:
        return out + f'\n[fasttest] {t}: stopped on an environment error: {env_err[:300]}\n__EXIT__ 125\n'
    if time.time() >= DEADLINE:
        DEADLINE_HIT.append(t)
        return out + f'\n[fasttest] {t}: run deadline reached ({DEADLINE_MIN} min); container stopped\n__EXIT__ 124\n'
    if jobs is None and oom_in(out):
        print(f'  {t}: a linker hit the {gb} GB cap ({OOM}); re-running with {LOW_JOBS} jobs', flush=True)
        retry = in_docker(cmd, vol, files, t, LOW_JOBS, image, extra)
        if oom_in(retry) and t not in SOLO and t in BUDGET:
            SOLO.append(t)
        return f'[fasttest] first run: a linker hit the {gb} GB memory cap; re-run with {LOW_JOBS} jobs\n' + retry
    # Every command line ends with `echo "__EXIT__ $?"`. A container stopped or killed from outside never prints
    # it, and its log then shows no failing crate: that counted as "0 failing" (wasm, 2026-12-17, container
    # stopped to free RAM). The last line must be the exit marker, or the run failed.
    tail = out.rstrip().splitlines()[-1] if out.strip() else ''
    if '__EXIT__' in cmd and not re.fullmatch(r'__EXIT__ \d+', tail.strip()):
        return out + (f'\n[fasttest] {t}: the container ended (docker status {p.returncode}) before its command '
                      f'printed an exit status: stopped or killed from outside\n__EXIT__ {p.returncode or 1}\n')
    return out


# clippy -D warnings inside the normal compile, exactly as tools/testrun.py --clippy (CI) runs it.
CLIPPY_ARGS = '-D__CLIPPY_HACKERY__warnings__CLIPPY_HACKERY__'


def clippy_env():
    driver = subprocess.run(['rustup', 'which', 'clippy-driver'], capture_output=True, text=True,
                            check=True).stdout.strip()
    return {'RUSTC_WORKSPACE_WRAPPER': driver, 'CLIPPY_ARGS': CLIPPY_ARGS}


# The same for a command in the CI image. Every cargo command of one target dir must use it (stage 2
# too): a command without the wrapper rebuilds every workspace crate and reruns every build script.
CLIPPY_WRAP = f'export RUSTC_WORKSPACE_WRAPPER="$(rustup which clippy-driver)" CLIPPY_ARGS={CLIPPY_ARGS}; '


def on_host(args, extra=None):
    os.makedirs(C_CACHE_HOST, exist_ok=True)
    env = dict(os.environ, CARGO_BUILD_JOBS=str(jobs_of('msvc')), NEXTSSL_C_CACHE=C_CACHE_HOST, **NO_DEBUGINFO,
               **EXTRA_ENV, **(extra or {}))
    p = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, errors='replace', env=env)
    return p.stdout + p.stderr


# Full docker/test.sh layers, run locally exactly as CI runs them and with the same preserved state
# (owner rule 2026-12-07): the C library cache, a target volume per layer, and the testrun result cache
# (a crate whose inputs passed before is not built or run again). Layers whose target dir is not on a
# volume yet need the owner's approval for that volume first (CLAUDE.md rule 4).
FULL_LAYERS = {
    'base': ({}, 'nsl-target', None),
    'wasm': ({'NEXTSSL_SKIP_BASE': '1', 'NEXTSSL_WASM': '1'}, 'nsl-wasm-target', None),
    'asan': ({'NEXTSSL_SKIP_BASE': '1', 'NEXTSSL_ASAN': '1'}, 'nsl-target', ('nsl-asan-target', '/tmp/target-asan')),
    'miri': ({'NEXTSSL_SKIP_BASE': '1', 'NEXTSSL_MIRI': '1'}, 'nsl-target', ('nsl-miri-target', '/tmp/target-miri')),
    'symbols': ({'NEXTSSL_SKIP_BASE': '1', 'NEXTSSL_SYMBOLS': '1'}, 'nsl-target', None),
}


# CI's merged caches in ghcr.io (tools/ci_ghcr_cache.py): the docker layers run in the same image as
# --full here, so their C libraries (and, with the same toolchain image, their passed results) are reused
# instead of compiled and tested again on this PC. CI layer -> local C cache folder.
CI_LAYER_CCACHE = {'wasm': 'wasm', 'asan': 'asan', 'symbols': 'linux', 'miri': 'linux'}
GHCR_CACHE = 'ghcr.io/qudslab/nextssl-cache'


def pull_ci(layers):
    work = C_CACHE_ROOT / 'tmp'  # never the system temp on C: (CLAUDE.md rule 3)
    work.mkdir(parents=True, exist_ok=True)
    tool = str(ROOT / 'tools' / 'ci_ghcr_cache.py')
    for layer in layers:
        if layer not in CI_LAYER_CCACHE:
            sys.exit(f'--pull-ci: unknown layer {layer} (one of {", ".join(sorted(CI_LAYER_CCACHE))})')
        for ref, dst in ((f'{GHCR_CACHE}:ccache-{layer}', C_CACHE_ROOT / CI_LAYER_CCACHE[layer]),
                         (f'{GHCR_CACHE}:results-{layer}', C_CACHE_ROOT / 'results' / layer)):
            subprocess.run([sys.executable, tool, 'pull', ref, str(dst), '--work', str(work)])


def run_full(layer, files):
    env, vol, own = FULL_LAYERS[layer]
    extra = []
    if own:
        if subprocess.run(['docker', 'volume', 'inspect', own[0]], capture_output=True).returncode:
            sys.exit(f'--full {layer} needs the Docker volume {own[0]} for {own[1]}, which does not exist; '
                     'creating a large volume needs the owner approval first (CLAUDE.md rule 4)')
        extra += ['-v', f'{own[0]}:{own[1]}']
    res = C_CACHE_ROOT / 'results' / layer
    res.mkdir(parents=True, exist_ok=True)
    rep = C_CACHE_ROOT / 'reports' / layer
    rep.mkdir(parents=True, exist_ok=True)
    extra += ['-v', f'{res}:/results', '-e', 'NEXTSSL_RESULT_CACHE=/results', '-v', f'{rep}:/report',
              '-e', 'NEXTSSL_REPORT_DIR=/report']
    envs = ' '.join(f'{k}={v}' for k, v in env.items())
    t0 = time.time()
    log = in_docker(f'{envs} sh docker/test.sh 2>&1; echo "__EXIT__ $?"', vol, files,
                    'wasm' if layer == 'wasm' else ('asan' if layer == 'asan' else 'linux'), extra=extra)
    out = ROOT / 'target'
    out.mkdir(exist_ok=True)
    (out / f'fasttest-full-{layer}.log').write_text(log, errors='replace')
    tail = [ln for ln in log.splitlines() if ln.startswith('[testrun] ') and (' tests: ' in ln or 'result cache' in ln)]
    for ln in tail:
        print('  ' + ln, flush=True)
    rc = 0 if '__EXIT__ 0' in log else 1
    print(f'FULL {layer}: {"clean" if rc == 0 else "FAILED"} in {int(time.time() - t0)} s '
          f'(log target/fasttest-full-{layer}.log, results cache {res})', flush=True)
    return rc


def main():
    global KEEP_DOCKER, JOBS_PER_GB, DEADLINE, DEADLINE_MIN, MIN_FREE_GB
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--targets', default='linux,wasm,msvc', help='comma list of linux,wasm,msvc,macos (macos: build check via Zig, local only)')
    ap.add_argument('-p', action='append', default=[], metavar='ID', help='algorithm id (repeatable)')
    ap.add_argument('--full', metavar='LAYER', choices=sorted(FULL_LAYERS),
                    help='run one full docker/test.sh layer with the preserved caches (C cache, target volume, '
                         'result cache under NEXTSSL_CACHE_ROOT/results/LAYER): passed crates are not run again')
    ap.add_argument('--build-image', action='store_true', help=f'(re)build {IMAGE} from git HEAD first')
    ap.add_argument('--pull-ci', metavar='LAYERS', default='',
                    help='comma list of CI docker layers (wasm,asan,symbols,miri): first add their merged C library '
                         'and result caches from ghcr.io to the local caches (needs `gh auth token` with read:packages)')
    ap.add_argument('--mem-gb', type=int, default=10, help='RAM budget for the whole run in GB (default 10)')
    ap.add_argument('--mode', choices=('local', 'ci'), default='local',
                    help='local (default): fastest on this PC, smoke runs SMOKE_JOBS algorithms at once; '
                         'ci: everything exactly as GitHub CI runs it (smoke one algorithm at a time)')
    ap.add_argument('--build-only', action='store_true',
                    help='stage 1 only (a chunk of a gate split to stay inside the 40 min cap; tests run separately '
                         'with tools/testrun.py, which has a per-test timeout)')
    ap.add_argument('--keep-docker', action='store_true',
                    help='leave Docker Desktop running at the end (default: stop it, which frees its VM memory)')
    ap.add_argument('--jobs-per-gb', type=int, default=JOBS_PER_GB,
                    help=f'cargo jobs per GB of a target\'s RAM share (default {JOBS_PER_GB})')
    ap.add_argument('--min-free-gb', type=int, default=MIN_FREE_GB,
                    help=f'refuse to start below this much free space on D: (default {MIN_FREE_GB}; lower it only '
                         'when the target volumes are already warm and the run adds little)')
    ap.add_argument('--deadline-min', type=int, default=DEADLINE_MIN,
                    help=f'stop the run (containers included) after this many minutes (default {DEADLINE_MIN}; owner cap 40)')
    a = ap.parse_args()
    KEEP_DOCKER = a.keep_docker
    DEADLINE_MIN = min(a.deadline_min, 40)
    MIN_FREE_GB = a.min_free_gb
    DEADLINE = time.time() + DEADLINE_MIN * 60
    start_watchdog()
    JOBS_PER_GB = max(1, a.jobs_per_gb)
    targets = [t for t in a.targets.split(',') if t]
    if a.pull_ci:
        pull_ci([x for x in a.pull_ci.split(',') if x])
    # CI layer 0: the static scans first, in seconds, before any compile (same command as the guard job).
    if subprocess.run([sys.executable, str(ROOT / 'tools' / 'ci_scan.py')]).returncode:
        sys.exit('STAGE 0 FAILED: tools/ci_scan.py (static scans); nothing built')
    check_disk()
    # msvc alone with --build-only runs on this host only: Docker is not needed (and may be down)
    host_only = targets == ['msvc'] and a.build_only
    if not host_only:
        check_vhdx()
        ensure_docker()
        cap_volumes()
    if a.mode == 'local':
        # same compile and test commands as CI; only the smoke loop runs several algorithms at once
        EXTRA_ENV['SMOKE_JOBS'] = str(min(os.cpu_count() or 4, 12))
    print(f'mode {a.mode}' + (f', SMOKE_JOBS={EXTRA_ENV["SMOKE_JOBS"]}' if EXTRA_ENV else ''), flush=True)
    # linux runs clippy + test builds of the biggest graph, so it gets the largest share
    # msvc had 2 (1 GB / 2 jobs): a cold Windows build ran only 247 build scripts in 40 min (2026-12-06)
    weight = {'linux': 4, 'wasm': 5, 'msvc': 4, 'macos': 3}
    total = sum(weight.get(t, 3) for t in targets)
    for t in targets:
        BUDGET[t] = max(1, a.mem_gb * weight.get(t, 3) // total)
    # stage 2: the linux smoke container shares the budget with the Windows cargo test on the host
    BUDGET['smoke'] = max(1, a.mem_gb - BUDGET.get('msvc', 0))
    print('RAM budget: ' + ', '.join(f'{t} {BUDGET[t]} GB / {jobs_of(t)} jobs' for t in targets), flush=True)

    if a.build_image:
        arch = subprocess.Popen(['git', 'archive', '--format=tar', 'HEAD'], cwd=ROOT, stdout=subprocess.PIPE)
        if subprocess.run(['docker', 'build', '-f', 'docker/Dockerfile.test', '-t', IMAGE, '-'],
                          stdin=arch.stdout).returncode:
            sys.exit('image build failed')

    if 'macos' in targets and (a.build_image or subprocess.run(['docker', 'image', 'inspect', IMAGE_MAC],
                                                                capture_output=True).returncode):
        # no build context: the Dockerfile only adds Zig and cargo-zigbuild on top of IMAGE
        with open(ROOT / 'docker' / 'Dockerfile.macos', 'rb') as df:
            if subprocess.run(['docker', 'build', '-t', IMAGE_MAC, '-'], stdin=df).returncode:
                sys.exit('macos image build failed')

    if a.p:
        dirs = [dir_of_id(i) for i in a.p]
        sel, ids = ' '.join('-p ' + crate_of(d) for d in dirs), ','.join(id_of(d) for d in dirs)
        what = f'{len(dirs)} selected algorithm(s)'
    else:
        sel, ids, what = '--workspace', '', 'ALL algorithms'
    files = source_files()
    if a.full:
        # one container gets the whole RAM budget
        for t in ('linux', 'wasm', 'asan'):
            BUDGET[t] = a.mem_gb
        return run_full(a.full, files)
    out = ROOT / 'target'
    out.mkdir(exist_ok=True)
    summary = []

    print(f'STAGE 1 BUILD: {what}, targets {",".join(targets)} in parallel ({len(files)} source files)', flush=True)

    def build(t):
        t0 = time.time()
        # Every command's exit status is printed as `__EXIT__ <n>`; a non-zero status fails the target even
        # when no crate can be named (e.g. a bad cargo flag), so nothing hides behind an earlier "Finished".
        if t == 'linux':
            # CI's build (tools/testrun.py --clippy): one `cargo build --tests` with clippy-driver as the
            # workspace wrapper, so lints and codegen come from one compile and the target dir is the one
            # testrun uses (a separate `cargo clippy` pass or another wrapper setting rebuilt every crate).
            log = in_docker(CLIPPY_WRAP + f'cargo build --tests --keep-going {sel} 2>&1; echo "__EXIT__ $?"; '
                            f'cargo test --no-run --no-fail-fast {sel} 2>&1; echo "__EXIT__ $?"', 'nsl-target', files, 'linux')
        elif t == 'wasm':
            if sel == '--workspace':
                # exactly CI's build (wasm) job: both wasm targets via docker/test.sh
                log = in_docker('NEXTSSL_SKIP_BASE=1 NEXTSSL_WASM_BUILD=1 sh docker/test.sh 2>&1; echo "__EXIT__ $?"',
                                'nsl-wasm-target', files, 'wasm')
            else:
                log = in_docker(WASM_ENV + f'cargo build --target wasm32-wasip1 --keep-going {sel} 2>&1; echo "__EXIT__ $?"; '
                                'export CC_wasm32_unknown_unknown=clang AR_wasm32_unknown_unknown=llvm-ar '
                                'CFLAGS_wasm32_unknown_unknown="--target=wasm32-wasip1 -isystem /usr/include/wasm32-wasi" '
                                'CXX_wasm32_unknown_unknown=clang++ CXXFLAGS_wasm32_unknown_unknown="--target=wasm32-wasip1 '
                                '-isystem /usr/include/wasm32-wasi/c++/v1 -isystem /usr/include/wasm32-wasi"; '
                                f'cargo build --target wasm32-unknown-unknown --keep-going {sel} 2>&1; echo "__EXIT__ $?"',
                                'nsl-wasm-target', files, 'wasm')
        elif t == 'macos':
            # Build check for Apple Silicon (CI's macos-latest is arm64): every crate and every test binary
            # compiled and linked by Zig; nothing runs. GitHub CI's macos job still runs the tests.
            log = in_docker('cargo-zigbuild build --target aarch64-apple-darwin --tests --keep-going '
                            f'{sel} 2>&1; echo "__EXIT__ $?"', 'nsl-macos-target', files, 'macos', image=IMAGE_MAC)
        elif t == 'msvc':
            # as linux: CI's testrun build (clippy-driver wrapper), then CI's exact `cargo test --no-run`
            wrap = clippy_env()
            log = on_host(['cargo', 'build', '--tests', '--keep-going'] + sel.split(), wrap)
            log += f'\n__EXIT__ {0 if "could not compile" not in log and "error:" not in log else 1}\n'
            tlog = on_host(['cargo', 'test', '--no-run', '--no-fail-fast'] + sel.split(), wrap)
            log += tlog + f'\n__EXIT__ {0 if "could not compile" not in tlog and "error:" not in tlog else 1}\n'
        else:
            raise SystemExit(f'unknown target {t}')
        (out / f'fasttest-{t}.log').write_text(log, errors='replace')
        rows = build_failures(log)
        print(f'  build {t}: {len(rows)} failing crate(s) in {int(time.time() - t0)} s', flush=True)
        return [f'build {t} {r}' for r in rows]

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(len(targets)) as pool:
        per = dict(zip(targets, pool.map(build, targets)))
    for t in list(SOLO):
        # see SOLO: the parallel stage is over, so this target alone may use the whole budget
        if time.time() >= DEADLINE:
            break
        BUDGET[t] = a.mem_gb
        print(f'  {t}: links need more than its share; building it again alone with {a.mem_gb} GB', flush=True)
        per[t] = build(t)
    for t in targets:
        summary += per[t]

    if summary:
        (out / 'fasttest-summary.txt').write_text('\n'.join(summary) + '\n')
        print(f'\nSTAGE 1 FAILED ({len(summary)} lines, target/fasttest-summary.txt). Stage 2 (tests) not run.')
        for r in summary:
            print('  ' + r)
        return 1

    if a.build_only:
        print('STAGE 1 clean on every target. STAGE 2 not run (--build-only).', flush=True)
        return 0
    stage2 = [t for t in ('linux', 'msvc') if t in targets]
    if not stage2:
        print('STAGE 1 clean. STAGE 2 not run: neither linux nor msvc is among --targets.', flush=True)
        return 0
    # linux: the smoke round trip per algorithm. msvc: CI's `test (windows-latest)` job, every test of the
    # workspace run on this Windows host (CI runs `cargo test --workspace`; --no-fail-fast reports every
    # failing crate in one pass). Both at once: one runs in Docker, the other on the host.
    print('STAGE 1 clean on every target. STAGE 2 TEST: ' + ', '.join(
        {'linux': 'linux smoke round trip per algorithm', 'msvc': 'Windows cargo test --workspace'}[t]
        for t in stage2), flush=True)

    def linux_smoke():
        t0 = time.time()
        if ids:
            # Selected algorithms: their own crate tests (round trip, lengths, KATs in glue); the registry would
            # pull in every algorithm. A SMOKE FAIL-style line is synthesised per failing crate.
            slog = in_docker(CLIPPY_WRAP + f'cargo test --no-fail-fast {sel} 2>&1 | tee /tmp/t.log; '
                             r"grep -oE '^error: test failed, to rerun pass `-p [a-z0-9-]+' /tmp/t.log "
                             r"| sed -E 's/.*-p (.*)/SMOKE FAIL \1: crate tests failed/'", 'nsl-target', files,
                             'smoke')
            slog += '\ntest result: (per-crate run)\n'
        else:
            slog = in_docker(CLIPPY_WRAP + f'cargo test -p nextssl-registry --test kat --no-fail-fast '
                             f'every_algorithm_instantiates_with_metadata_sizes_and_behaves -- --nocapture '
                             f'--test-threads {EXTRA_ENV.get("SMOKE_JOBS", "4")} 2>&1',
                             'nsl-target', files, 'smoke')
        (out / 'fasttest-smoke.log').write_text(slog, errors='replace')
        rows = [f'smoke {r}' for r in smoke_failures(slog)]
        print(f'  test linux smoke: {len(rows)} failure(s) in {int(time.time() - t0)} s', flush=True)
        return rows

    def msvc_test():
        # CI's Windows test step (tools/testrun.py, same options as platform.yml) with the local result
        # cache (owner rule 2026-12-07): a crate whose inputs passed before is neither built nor run again.
        t0 = time.time()
        res = C_CACHE_ROOT / "results" / "msvc"
        res.mkdir(parents=True, exist_ok=True)
        rep = out / 'fasttest-msvc-report'
        slow = []
        for c in ('xmss-sha2-16-192', 'xmss-sha2-16-256', 'xmss-sha2-16-512', 'xmss-shake-16-256',
                  'xmss-shake-16-512', 'xmss-shake256-16-192', 'xmss-shake256-16-256', 'gui-448',
                  'gravitysphincsl', 'gravitysphincsm', 'preon192a', 'preon192b', 'preon192c'):
            slow += ['--crate-timeout', f'nextssl-algo-{c}=1800']
        tlog = on_host([sys.executable, 'tools/testrun.py', '--out', str(rep), '--clippy', '--result-cache',
                        str(res), '--jobs', str(jobs_of('msvc')), '--heavy-secs', '60',
                        '--umbrella-features', 'nextssl-registry/copyleft,nextssl-registry/all-heavy',
                        '--timeout', '600', '--crate-timeout', 'nextssl-registry=3600'] + slow
                       + ['--'] + sel.split())
        (out / 'fasttest-msvc-test.log').write_text(tlog, errors='replace')
        rows = []
        fj = rep / 'test-failures.json'
        if fj.exists():
            rows = sorted({x['crate'] for x in json.loads(fj.read_text(encoding='utf-8')).get('failures', [])})
            rows = [f'test msvc {c}: failed ({rep.name}/test-summary.md)' for c in rows]
        else:
            rows = ['test msvc: testrun wrote no report (target/fasttest-msvc-test.log)']
        cached = [ln for ln in tlog.splitlines() if 'result cache' in ln]
        print(f'  test msvc (testrun): {len(rows)} failure(s) in {int(time.time() - t0)} s'
              + (f'; {cached[-1].strip()}' if cached else ''), flush=True)
        return rows

    jobs = {'linux': linux_smoke, 'msvc': msvc_test}
    summary = []
    with ThreadPoolExecutor(len(stage2)) as pool:
        for rows in pool.map(lambda t: jobs[t](), stage2):
            summary += rows
    (out / 'fasttest-summary.txt').write_text('\n'.join(summary) + '\n')
    print(f'STAGE 2: {len(summary)} failure(s)')
    for r in summary:
        print('  ' + r)
    return 1 if summary else 0


KEEP_DOCKER = False
DOCKER_DESKTOP = pathlib.Path(r'C:\Program Files\Docker\Docker\Docker Desktop.exe')


def docker_up():
    return subprocess.run(['docker', 'info'], capture_output=True).returncode == 0


def ensure_docker():
    """Docker Desktop is not started at login (owner's choice, it holds ~10 GB of VM memory): start it here."""
    if docker_up():
        return
    print('starting Docker Desktop ...', flush=True)
    started = subprocess.run(['docker', 'desktop', 'start'], capture_output=True).returncode == 0
    if not started and DOCKER_DESKTOP.is_file():
        subprocess.Popen([str(DOCKER_DESKTOP)])
    for _ in range(90):
        if docker_up():
            print('Docker is up', flush=True)
            return
        time.sleep(2)
    sys.exit('Docker did not start within 3 minutes')


def cleanup():
    """Owner rule: after every run give memory and CPU back. Stops this tool's containers (if a run was
    interrupted), drops the Docker VM's page cache, then stops Docker Desktop (unless --keep-docker), which
    gives the VM's memory (up to the 10 GB .wslconfig cap) back to Windows. First it runs tools/cache_gc.py
    --apply (owner rule 2026-12-15: all caches together <= 70 GB, outdated caches deleted, never stacked); that
    also measures the Docker images and volumes while the engine still runs."""
    gc = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cache_gc.py'),
                         '--apply'], capture_output=True, text=True)
    print(gc.stdout.rstrip(), flush=True)
    if gc.returncode != 0:
        print('cleanup: caches are over the 70 GB budget - clean them before the next run', flush=True)
    if not docker_up():
        return
    n = stop_own_containers()
    ids = subprocess.run(['docker', 'ps', '-q', '--filter', f'ancestor={IMAGE}'], capture_output=True,
                         text=True).stdout.split()
    if ids:
        subprocess.run(['docker', 'stop'] + ids, capture_output=True)
    left = subprocess.run(['docker', 'ps', '-aq', '--filter', f'ancestor={IMAGE}'], capture_output=True,
                          text=True).stdout.split()
    print(f'cleanup: {n + len(ids)} container(s) of this run stopped; {len(left)} {IMAGE} container(s) left '
          f'(running or stopped){" - check docker ps -a" if left else ""}', flush=True)
    subprocess.run(['docker', 'run', '--rm', '--privileged', '--pid=host', IMAGE, 'sh', '-c',
                    'sync; echo 3 > /proc/sys/vm/drop_caches'], capture_output=True)
    msg = 'cleanup: containers stopped, Docker VM page cache dropped'
    if not KEEP_DOCKER:
        if subprocess.run(['docker', 'ps', '-q'], capture_output=True, text=True).stdout.strip():
            msg += '; Docker left running (other containers are running)'
        elif subprocess.run(['docker', 'desktop', 'stop'], capture_output=True).returncode == 0:
            msg += '; Docker Desktop stopped (VM memory returned)'
        else:
            msg += '; could not stop Docker Desktop (docker desktop stop failed)'
    print(msg, flush=True)


if __name__ == '__main__':
    try:
        rc = main()
        if DEADLINE_HIT:
            print(f'FAILED: deadline ({DEADLINE_MIN} min) reached on {", ".join(sorted(set(DEADLINE_HIT)))}', flush=True)
            rc = 1
    finally:
        cleanup()
    sys.exit(rc)
