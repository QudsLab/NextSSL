#!/usr/bin/env python3
"""Large CI caches in the GitHub container registry (owner rule 2026-12-07, CI and local).

    python3 tools/ci_ghcr_cache.py pull REF DIR [--output NAME]
    python3 tools/ci_ghcr_cache.py push REF DIR [--if-changed STAMP] [--part-mb N]
    python3 tools/ci_ghcr_cache.py mtimes-restore TARGET_DIR [--root DIR]
    python3 tools/ci_ghcr_cache.py mtimes-save TARGET_DIR [--root DIR]
    python3 tools/ci_ghcr_cache.py prune PACKAGE [--hours H]
    python3 tools/ci_ghcr_cache.py trim TARGET_DIR [--keep N] [--min-mb N]

Why: the Actions cache holds 10 GB for the whole repository, so compiled Rust output (target/) and the
Rust objects of sccache never fitted, and every run compiled the workspace again. The repository is
public, so packages in ghcr.io cost nothing and have no total limit. A cache is one OCI artifact per
REF (ghcr.io/<owner>/nextssl-cache:<kind>-<job>), overwritten by each push; its layers are the parts
of one tar stream (zstd when the runner has it), at most --part-mb each (default 1024).

pull  restores REF into DIR (DIR is created; a file already there is replaced only by one that is not
      older, so a job's own older copy never hides a newer merged entry). A missing REF is a
      cache miss, not an error: exit 0, and with --output NAME the step output NAME=true/false is
      written to $GITHUB_OUTPUT. A registry or network error is also reported as a miss (exit 0), so
      a cache outage costs time, never a wrong result.
push  stores DIR as REF (metered: a stalled transfer is retried; --max-seconds, default 1500, caps it). --if-changed STAMP: push only when a file below DIR is not older than STAMP
      (nothing built = nothing to store; saves minutes in a run where every crate was cached).
      --output NAME: NAME=true when the registry holds DIR afterwards (pushed, or unchanged).

mtimes-restore / mtimes-save make a restored target/ directory usable by cargo, which decides from
file times whether a path crate must be rebuilt. A fresh checkout gives every file the checkout time,
newer than any restored output, so cargo would rebuild everything. mtimes-save writes
TARGET_DIR/.nextssl-mtimes: the git blob id and mtime of every tracked file as the build saw it.
mtimes-restore sets each tracked file whose blob id is unchanged back to that mtime; a changed or new
file keeps its checkout time, which is newer than every output built from the old content, so cargo
rebuilds exactly what depends on it. Blob ids come from `git ls-files -s` (no file is hashed here).

prune deletes the package's untagged versions older than H hours (every push moves its tag to a new
      version; GH_TOKEN with packages: write).

trim  deletes superseded large build outputs in a restored target/ (the linux-x64 catalog job's grew by about 4 GB with
      every change, to 76 GB, until the runner's disk was full: run 49864215456).

Transport: the oras CLI (oras-project/setup-oras), logged in to ghcr.io before. Without oras (the owner's
PC, windows-arm64: setup-oras has no build for it), push and pull use the registry API directly with GHCR_TOKEN or `gh auth token`, and unpacks with Python's
own zstd (3.14+). Standard library only.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

MEDIA = 'application/vnd.nextssl.cache.part'
MANIFEST = '.nextssl-mtimes'


def log(msg):
    print(f'[ghcr-cache] {msg}', flush=True)


def set_output(name, value):
    out = os.environ.get('GITHUB_OUTPUT')
    if name and out:
        with open(out, 'a', encoding='utf-8') as f:
            f.write(f'{name}={value}\n')


def have(tool):
    return shutil.which(tool) is not None


class PartWriter:
    """File-like sink that splits a byte stream into numbered files of at most `limit` bytes."""

    def __init__(self, folder, ext, limit):
        self.folder, self.ext, self.limit = folder, ext, limit
        self.paths, self.f, self.n = [], None, 0

    def _next(self):
        if self.f:
            self.f.close()
        p = os.path.join(self.folder, f'part{len(self.paths):04d}{self.ext}')
        self.paths.append(p)
        self.f, self.n = open(p, 'wb'), 0

    def write(self, data):
        mv = memoryview(data)
        while mv:
            if self.f is None or self.n >= self.limit:
                self._next()
            k = min(len(mv), self.limit - self.n)
            self.f.write(mv[:k])
            self.n += k
            mv = mv[k:]
        return len(data)

    def close(self):
        if self.f:
            self.f.close()
            self.f = None


# Written by every cargo or test run whether or not anything was compiled: never stored, never a reason
# to push (cargo-timings: --timings reports; tmp: CARGO_TARGET_TMPDIR of the tests; .cargo-lock).
SKIP_FILES = {'.cargo-lock', MANIFEST + '.tmp'}
SKIP_DIRS = {'cargo-timings'}
SKIP_TOP_DIRS = {'tmp'}


def walk_cache(root):
    for dirpath, dirnames, names in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        depth = 0 if rel == '.' else rel.count(os.sep) + 1
        # tmp directly below the target directory, or below one of its subdirectories (the docker jobs
        # store /tmp/target, /tmp/target-asan and /tmp/target-miri as t/, asan/, miri/).
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS
                             and not (depth <= 1 and d in SKIP_TOP_DIRS))
        yield dirpath, sorted(n for n in names if n not in SKIP_FILES)


HASH = re.compile(r'(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])')


def cmd_trim(a):
    """Deletes superseded build outputs: cargo writes every variant of a file under a new hash and never removes the old
    one. Files of at least --min-mb whose paths differ only in the 16-digit hashes are versions of one output; the
    --keep newest stay. A file cargo still wanted is only built again, so this can cost time, never a wrong result."""
    groups = {}
    total = 0
    for dirpath, names in walk_cache(a.dir):
        for n in names:
            p = os.path.join(dirpath, n)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            total += st.st_size
            if st.st_size >= a.min_mb << 20 and HASH.search(os.path.relpath(p, a.dir)):
                key = HASH.sub('#', os.path.relpath(p, a.dir))
                groups.setdefault(key, []).append((st.st_mtime, st.st_size, p))
    files = freed = 0
    for versions in groups.values():
        for _, size, p in sorted(versions, reverse=True)[a.keep:]:
            os.unlink(p)
            files += 1
            freed += size
    log(f'trimmed {files} superseded files, {freed >> 20} MB of {total >> 20} MB in {a.dir}')
    return 0


def newest_mtime_at_least(root, stamp):
    for dirpath, names in walk_cache(root):
        for n in names:
            if n == MANIFEST:
                continue
            try:
                if os.path.getmtime(os.path.join(dirpath, n)) >= stamp:
                    return True
            except OSError:
                pass
    return False


def cmd_push(a):
    set_output(a.output, 'false')
    if not os.path.isdir(a.dir):
        log(f'{a.dir} does not exist: nothing to push')
        return 0
    if a.if_changed:
        if not os.path.exists(a.if_changed):
            log(f'stamp {a.if_changed} missing: pushing')
        elif not newest_mtime_at_least(a.dir, os.path.getmtime(a.if_changed)):
            log(f'nothing below {a.dir} changed since the restore: {a.ref} kept as it is')
            set_output(a.output, 'true')
            return 0
    t0 = time.time()
    if a.max_seconds:
        PUSH_DEADLINE[0] = t0 + a.max_seconds
    work = tempfile.mkdtemp(prefix='ghcr-push-', dir=a.work)
    try:
        zstd = have('zstd')
        part_mb = a.part_mb if have('oras') else min(a.part_mb, HTTP_PART_MB)
        sink = PartWriter(work, '.tar.zst' if zstd else '.tar', part_mb << 20)
        proc = None
        if zstd:
            proc = subprocess.Popen(['zstd', '-q', '-T0', '-3', '-c'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            import threading

            def pump():
                for chunk in iter(lambda: proc.stdout.read(1 << 20), b''):
                    sink.write(chunk)
            th = threading.Thread(target=pump)
            th.start()
            tar_out = proc.stdin
        else:
            tar_out = sink
        size = 0
        late = False
        with tarfile.open(fileobj=tar_out, mode='w|', format=tarfile.PAX_FORMAT) as tar:
            for dirpath, names in walk_cache(a.dir):
                # Packing counts against --max-seconds too: on a slow runner packing alone ran past the step
                # limit (CI run 49355825445, windows-arm64 and asan), which cancels the job though its tests
                # passed. Past the deadline nothing is pushed: a cache miss next time, never a wrong result.
                if time.time() > PUSH_DEADLINE[0]:
                    late = True
                    break
                for n in names:
                    p = os.path.join(dirpath, n)
                    if os.path.islink(p) or not os.path.isfile(p):
                        continue
                    rel = os.path.relpath(p, a.dir).replace(os.sep, '/')
                    try:
                        tar.add(p, arcname=rel, recursive=False)
                        size += os.path.getsize(p)
                    except OSError as e:
                        log(f'skipped {rel}: {e}')
        if proc:
            proc.stdin.close()
            th.join()
            if proc.wait() != 0:
                log('zstd failed: not pushed')
                return 0
        sink.close()
        if late:
            log(f'time limit reached while packing ({time.time() - t0:.0f} s): {a.ref} not updated')
            return 0
        packed = sum(os.path.getsize(p) for p in sink.paths)
        log(f'packed {size >> 20} MB into {len(sink.paths)} part(s), {packed >> 20} MB, {time.time() - t0:.0f} s')
        err = push_parts(a.ref, work, sink.paths)
        if err:
            # A failed push loses this run's additions only; the previous cache stays in the registry.
            log(f'push failed ({err}): {a.ref} not updated')
            return 0
        log(f'pushed {a.ref} in {time.time() - t0:.0f} s')
        set_output(a.output, 'true')
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


def registry_get(url, token, accept=None):
    """GET from ghcr.io; a redirect (blob storage) is followed without the registry token."""
    import urllib.error
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    req = urllib.request.Request(url, headers={'Authorization': f'Bearer {token}'})
    if accept:
        req.add_header('Accept', accept)
    try:
        return urllib.request.build_opener(NoRedirect).open(req, timeout=120)
    except urllib.error.HTTPError as e:
        if e.code in (301, 302, 303, 307, 308) and e.headers.get('Location'):
            return urllib.request.urlopen(e.headers['Location'], timeout=120)
        raise


# Time limit of one pull (--max-seconds): past it the pull is a miss, so a slow runner (windows-arm64 took
# 14+ min on a target/ restore in run 47835345055) builds instead of waiting.
PULL_DEADLINE = [float('inf')]
CHILDREN = []  # zstd processes of this pull: killed when it ends, also on a time limit


# Transfer watchdog (owner, 2026-12-09): a stuck upload held windows-arm64 / test 1/3 for 23+ min in
# "Store the build directory" (run 48201718144). Every transfer is metered: slower than MIN_RATE over
# STALL_WINDOW seconds counts as stalled and the transfer is restarted (at most ATTEMPTS times); past the
# call's --max-seconds it gives up. A blocked socket raises after SOCKET_TIMEOUT, so no wait is unbounded.
MIN_RATE = 512 << 10
STALL_WINDOW = 90
SOCKET_TIMEOUT = 120
ATTEMPTS = 3
PUSH_DEADLINE = [float('inf')]
HTTP_UPLOADS = 8        # parts sent at once without oras
HTTP_PART_MB = 256      # and their size (with oras: --part-mb)


class Stalled(OSError):
    pass


class Meter:
    """Counts the bytes of one transfer; raises Stalled when it is too slow, TimeoutError past `deadline`."""

    def __init__(self, what, deadline, floor=MIN_RATE):
        self.what, self.deadline, self.floor = what, deadline, floor
        self.total = self.mark_n = 0
        self.t0 = self.mark_t = time.time()

    def add(self, n):
        self.total += n
        now = time.time()
        if now > self.deadline[0]:
            raise TimeoutError(f'time limit reached during {self.what}')
        span = now - self.mark_t
        if span >= STALL_WINDOW:
            rate = (self.total - self.mark_n) / span
            log(f'{self.what}: {self.total >> 20} MB, {rate / (1 << 20):.1f} MB/s over the last {span:.0f} s')
            if rate < self.floor:
                raise Stalled(f'{self.what} stalled: {rate / 1024:.0f} KiB/s over {span:.0f} s '
                              f'(floor {self.floor >> 10} KiB/s)')
            self.mark_t, self.mark_n = now, self.total


class MeteredFile:
    """Read side of an upload body: every chunk http.client sends passes the meter."""

    def __init__(self, f, meter):
        self.f, self.meter = f, meter

    def read(self, n=-1):
        b = self.f.read(n if n and n > 0 else 1 << 20)
        self.meter.add(len(b))
        return b


def retrying(what, fn, deadline):
    """Runs fn() up to ATTEMPTS times; a stall, network or registry error is retried while time is left."""
    for attempt in range(1, ATTEMPTS + 1):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001 - any transfer failure may be retried
            if attempt == ATTEMPTS or time.time() + 5 * attempt >= deadline[0]:
                raise
            log(f'{what}: attempt {attempt} failed ({type(e).__name__}: {e}); retrying')
            time.sleep(5 * attempt)


def sha256_file(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return 'sha256:' + h.hexdigest()


def kill_tree(proc):
    """Kills PROC and its children without waiting on their pipes (taskkill /T on Windows)."""
    try:
        if os.name == 'nt':
            subprocess.run(['taskkill', '/T', '/F', '/PID', str(proc.pid)], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=30)
        else:
            proc.kill()
    except (OSError, subprocess.SubprocessError):
        pass


def over_deadline():
    if time.time() > PULL_DEADLINE[0]:
        raise TimeoutError('time limit of the pull reached')


def http_fetch(ref, work):
    """Download REF's parts over the registry API (no oras: the owner's PC). Token: GHCR_TOKEN or `gh auth
    token` (needs read:packages). Every blob is checked against its sha256 digest."""
    import hashlib
    import json
    import urllib.request
    host, rest = ref.split('/', 1)
    name, tag = rest.rsplit(':', 1)
    bearer = registry_token(host, name, 'pull')
    man = json.load(registry_get(f'https://{host}/v2/{name}/manifests/{tag}', bearer,
                                 'application/vnd.oci.image.manifest.v1+json'))
    for layer in man.get('layers', []):
        title = layer.get('annotations', {}).get('org.opencontainers.image.title', '')
        if not title.startswith('part') or '/' in title or '\\' in title:
            continue
        h = hashlib.sha256()
        meter = Meter(f'download {title}', PULL_DEADLINE)
        with registry_get(f'https://{host}/v2/{name}/blobs/{layer["digest"]}', bearer) as r, \
                open(os.path.join(work, title), 'wb') as f:
            for chunk in iter(lambda: r.read(1 << 20), b''):
                h.update(chunk)
                f.write(chunk)
                meter.add(len(chunk))
                over_deadline()
        if 'sha256:' + h.hexdigest() != layer['digest']:
            raise OSError(f'{title}: digest mismatch')


def fetch_parts(ref, work):
    """Parts of REF in `work`; returns an error text, or None when they are there."""
    if have('oras'):
        left = PULL_DEADLINE[0] - time.time()
        # Output goes to a file, not a pipe: on Windows subprocess.run(timeout=) kills oras but then waits
        # for the pipes to close, which a stuck transfer can hold open (windows-x64 sat 35+ min in this
        # step, CI run 47935183812). On the deadline the whole process tree is killed and not waited on.
        log_path = os.path.join(work, 'oras.log')
        with open(log_path, 'w+', encoding='utf-8', errors='replace') as out:
            proc = subprocess.Popen(['oras', 'pull', '--concurrency', '8', '-o', work, ref],
                                    stdout=out, stderr=subprocess.STDOUT)
            try:
                rc = proc.wait(timeout=None if left == float('inf') else max(left, 1))
            except subprocess.TimeoutExpired:
                kill_tree(proc)
                return 'time limit of the pull reached while downloading'
            out.seek(0)
            msg = out.read().strip().splitlines()
        os.remove(log_path)
        if rc != 0:
            return msg[-1] if msg else f'oras exit {rc}'
        return None
    try:
        http_fetch(ref, work)
        return None
    except Exception as e:  # noqa: BLE001 - any registry/network failure is a cache miss
        return f'{type(e).__name__}: {e}'


def zstd_reader(paths):
    """Decompressed stream of the concatenated parts: the zstd tool, or Python's own (3.14+)."""
    if have('zstd'):
        import threading
        proc = subprocess.Popen(['zstd', '-q', '-d', '-c'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        CHILDREN.append(proc)

        def feed():
            try:
                for p in paths:
                    with open(p, 'rb') as f:
                        shutil.copyfileobj(f, proc.stdin, 1 << 20)
                    os.remove(p)
            finally:
                proc.stdin.close()
        th = threading.Thread(target=feed, daemon=True)
        th.start()
        def done():
            # Bounded by the pull's own deadline: a stuck zstd is a timeout, never a wait for ever.
            th.join(max(1.0, min(PULL_DEADLINE[0] - time.time(), 3600)))
            if th.is_alive():
                raise TimeoutError('time limit of the pull reached while unpacking')
            try:
                return proc.wait(timeout=max(1.0, min(PULL_DEADLINE[0] - time.time(), 3600))) == 0
            except subprocess.TimeoutExpired:
                raise TimeoutError('time limit of the pull reached while unpacking') from None
        return proc.stdout, done
    try:
        from compression import zstd
    except ImportError:
        return None, None
    return zstd.ZstdFile(ConcatReader(paths), 'rb'), lambda: True


def source_annotation():
    """Links a new package to this repository (its workflows may then read, write and prune it)."""
    if not os.environ.get('GITHUB_REPOSITORY'):
        return {}
    return {'org.opencontainers.image.source':
            f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{os.environ['GITHUB_REPOSITORY']}"}


def registry_token(host, name, scope):
    import base64
    import json
    import urllib.request
    tok = os.environ.get('GHCR_TOKEN') or subprocess.run(['gh', 'auth', 'token'], capture_output=True,
                                                         text=True).stdout.strip()
    basic = base64.b64encode(f'token:{tok}'.encode()).decode()
    req = urllib.request.Request(f'https://{host}/token?scope=repository:{name}:{scope}',
                                 headers={'Authorization': f'Basic {basic}'})
    return json.load(urllib.request.urlopen(req, timeout=60))['token']


def http_push(ref, paths, digests):
    """OCI distribution API push (no oras: windows-arm64 has no oras build): one blob per part, an empty
    config, then the manifest under the tag. Each blob is metered and retried on its own; a blob the
    registry already holds (an earlier attempt) is not sent again."""
    import hashlib
    import json
    import urllib.error
    import urllib.parse
    import urllib.request
    host, rest = ref.split('/', 1)
    name, tag = rest.rsplit(':', 1)
    auth = {}

    def login():
        auth['Authorization'] = f"Bearer {registry_token(host, name, 'pull,push')}"

    def blob(digest, size, data_path=None, data=None):
        try:
            urllib.request.urlopen(urllib.request.Request(f'https://{host}/v2/{name}/blobs/{digest}', headers=auth,
                                                          method='HEAD'), timeout=SOCKET_TIMEOUT)
            return  # already in the registry
        except urllib.error.HTTPError as e:
            if e.code == 401:
                login()
            if e.code not in (401, 404):
                raise
        r = urllib.request.urlopen(urllib.request.Request(f'https://{host}/v2/{name}/blobs/uploads/', data=b'',
                                                          headers=auth, method='POST'), timeout=SOCKET_TIMEOUT)
        loc = urllib.parse.urljoin(f'https://{host}/', r.headers['Location'])
        loc += ('&' if '?' in loc else '?') + 'digest=' + urllib.parse.quote(digest)
        hdr = dict(auth, **{'Content-Type': 'application/octet-stream', 'Content-Length': str(size)})
        if data_path:
            with open(data_path, 'rb') as f:
                body = MeteredFile(f, Meter(f'upload {os.path.basename(data_path)}', PUSH_DEADLINE,
                                         MIN_RATE // HTTP_UPLOADS))
                urllib.request.urlopen(urllib.request.Request(loc, data=body, headers=hdr, method='PUT'),
                                       timeout=SOCKET_TIMEOUT)
        else:
            urllib.request.urlopen(urllib.request.Request(loc, data=data, headers=hdr, method='PUT'),
                                   timeout=SOCKET_TIMEOUT)

    retrying('registry login', login, PUSH_DEADLINE)
    cfg = b'{}'
    cfg_digest = 'sha256:' + hashlib.sha256(cfg).hexdigest()
    retrying('upload config', lambda: blob(cfg_digest, len(cfg), data=cfg), PUSH_DEADLINE)
    # Several parts at once: one connection from windows-arm64 carried 1.9 MB/s, so a 4.6 GB build directory hit
    # the time limit and was lost (CI run 48797154921), and the next run compiled it again.
    import concurrent.futures

    def one(pd):
        p, d = pd
        retrying(f'upload {os.path.basename(p)}', lambda: blob(d, os.path.getsize(p), data_path=p), PUSH_DEADLINE)
    with concurrent.futures.ThreadPoolExecutor(HTTP_UPLOADS) as ex:
        list(ex.map(one, zip(paths, digests)))
    layers = [{'mediaType': MEDIA, 'digest': d, 'size': os.path.getsize(p),
               'annotations': {'org.opencontainers.image.title': os.path.basename(p)}}
              for p, d in zip(paths, digests)]
    man = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
           'artifactType': 'application/vnd.nextssl.cache',
           'config': {'mediaType': 'application/vnd.oci.empty.v1+json', 'digest': cfg_digest, 'size': len(cfg)},
           'layers': layers, 'annotations': source_annotation()}
    body = json.dumps(man).encode()
    retrying('upload manifest', lambda: urllib.request.urlopen(urllib.request.Request(
        f'https://{host}/v2/{name}/manifests/{tag}', data=body, method='PUT',
        headers=dict(auth, **{'Content-Type': 'application/vnd.oci.image.manifest.v1+json'})),
        timeout=SOCKET_TIMEOUT), PUSH_DEADLINE)


def oras_push(ref, work, paths):
    """One oras push, killed (whole process tree) at the end of its time budget: the parts' size at
    MIN_RATE, capped by the call's --max-seconds."""
    size = sum(os.path.getsize(p) for p in paths)
    budget = min(PUSH_DEADLINE[0] - time.time(), max(SOCKET_TIMEOUT, size / MIN_RATE))
    if budget <= 0:
        raise TimeoutError('time limit reached before the upload')
    ann = [x for k, v in source_annotation().items() for x in ('--annotation', f'{k}={v}')]
    files = [f'{os.path.basename(p)}:{MEDIA}' for p in paths]
    t0 = time.time()
    proc = subprocess.Popen(['oras', 'push', '--concurrency', '8', '--artifact-type',
                             'application/vnd.nextssl.cache'] + ann + [ref] + files, cwd=work)
    try:
        rc = proc.wait(timeout=budget)
    except subprocess.TimeoutExpired:
        kill_tree(proc)
        raise Stalled(f'oras push of {size >> 20} MB not done in {budget:.0f} s')
    if rc != 0:
        raise OSError(f'oras exit {rc}')
    log(f'oras push: {size >> 20} MB at {size / max(time.time() - t0, 1) / (1 << 20):.1f} MB/s')


def remote_layers(ref):
    """Digests of REF's layers as the registry holds them now."""
    import json
    if have('oras'):
        r = subprocess.run(['oras', 'manifest', 'fetch', ref], capture_output=True, text=True,
                           timeout=SOCKET_TIMEOUT)
        if r.returncode != 0:
            raise OSError(f'oras manifest fetch exit {r.returncode}: {r.stderr.strip()[-200:]}')
        man = json.loads(r.stdout)
    else:
        host, rest = ref.split('/', 1)
        name, tag = rest.rsplit(':', 1)
        man = json.load(registry_get(f'https://{host}/v2/{name}/manifests/{tag}', registry_token(host, name, 'pull'),
                                     'application/vnd.oci.image.manifest.v1+json'))
    return sorted(layer['digest'] for layer in man.get('layers', []))


def push_parts(ref, work, paths):
    """Pushes the parts as REF and checks that the registry's manifest now lists exactly their digests;
    returns an error text, or None. Only a checked push counts as stored (--output true), so nothing that
    deletes an older cache runs after a push that did not complete."""
    try:
        digests = [sha256_file(p) for p in paths]
        if have('oras'):
            retrying('oras push', lambda: oras_push(ref, work, paths), PUSH_DEADLINE)
        else:
            http_push(ref, paths, digests)
        got = retrying('manifest check', lambda: remote_layers(ref), PUSH_DEADLINE)
        if got != sorted(digests):
            return f'registry manifest lists {len(got)} layer(s) that do not match the {len(digests)} part(s) sent'
        return None
    except Exception as e:  # noqa: BLE001 - any registry/network failure only loses this push
        return f'{type(e).__name__}: {e}'


def cmd_pull(a):
    t0 = time.time()
    if a.max_seconds:
        PULL_DEADLINE[0] = t0 + a.max_seconds
    os.makedirs(a.dir, exist_ok=True)
    work = tempfile.mkdtemp(prefix='ghcr-pull-', dir=a.work)
    # Unpacked next to DIR first and moved in only when complete: a broken download never leaves half an
    # entry in DIR (a C library manifest without its library, a target/ without its mtimes).
    stage = os.path.normpath(a.dir) + '.ghcr-stage'
    shutil.rmtree(stage, ignore_errors=True)
    # An empty DIR (every CI restore) is unpacked into directly: one write per file instead of two
    # (Windows runners: about 3 ms per file, so the move doubled a 100k-file restore). A failure empties
    # it again, so half an entry is never left behind either way.
    with os.scandir(a.dir) as it:
        direct = next(it, None) is None
    dest = a.dir if direct else stage

    def miss(why, value='false'):
        for c in CHILDREN:
            kill_tree(c)
        if direct:
            # A rename is one call; deleting a half-unpacked 100k-file tree file by file took minutes on
            # Windows runners. The renamed copy is left to the runner's cleanup.
            aside = f'{os.path.normpath(a.dir)}.miss-{os.getpid()}'
            try:
                os.rename(a.dir, aside)
                os.makedirs(a.dir, exist_ok=True)
            except OSError:
                for e in os.listdir(a.dir):
                    p = os.path.join(a.dir, e)
                    shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.remove(p)
        log(f'miss: {a.ref} ({why})')
        set_output(a.output, value)
        return 0
    try:
        err = fetch_parts(a.ref, work)
        if err:
            return miss(err, 'timeout' if 'time limit' in err else 'false')
        parts = sorted(os.path.join(work, f) for f in os.listdir(work) if f.startswith('part'))
        if not parts:
            return miss('no parts')
        mb = sum(os.path.getsize(x) for x in parts) >> 20
        log(f'downloaded {mb} MB in {time.time() - t0:.0f} s')
        done = lambda: True  # noqa: E731
        if parts[0].endswith('.zst'):
            src, done = zstd_reader(parts)
            if src is None:
                return miss('zstd-compressed, and neither the zstd tool nor Python 3.14 zstd is here')
        else:
            src = ConcatReader(parts)
        n = 0
        with tarfile.open(fileobj=src, mode='r|') as tar:
            for m in tar:
                if not (m.isfile() or m.islnk()) or any(x.startswith('/') or '..' in x.split('/')
                                                        for x in (m.name, m.linkname)):
                    continue
                if m.islnk():
                    # A second name of a file already unpacked. cargo 1.99 keeps every build script under two
                    # names (build-script-build and build_script_build-<hash>); these entries were skipped, so
                    # cargo found an output missing and rebuilt the whole workspace on Windows in every run
                    # (windows-x64 1/5, CI run 48938371588: 3100+ crates for 21 that had changed).
                    first, second = os.path.join(dest, m.linkname), os.path.join(dest, m.name)
                    if not os.path.isfile(first):
                        log(f'link {m.name}: {m.linkname} is not in the archive')
                        continue
                    os.makedirs(os.path.dirname(second), exist_ok=True)
                    if os.path.exists(second):
                        os.remove(second)
                    try:
                        os.link(first, second)
                    except OSError:
                        shutil.copy2(first, second)
                else:
                    tar.extract(m, dest, set_attrs=True, filter='fully_trusted')
                n += 1
                if n % 512 == 0:
                    over_deadline()
        # tarfile stops at the end-of-archive blocks and leaves the record padding (up to 10 KB) unread.
        # With the zstd tool that rest sits in its stdout pipe, which on Windows holds only 4 KB: zstd then
        # blocks, the feeding thread blocks on zstd's stdin, and done() waited for ever (windows-x64 sat
        # 21 min after "downloaded 35 MB in 1 s" until the step's limit). Read the stream to its end first.
        while src.read(1 << 16):
            over_deadline()
        if not done():
            return miss('zstd failed while unpacking')
        older = 0
        for dirpath, _, names in (() if direct else os.walk(stage)):
            rel = os.path.relpath(dirpath, stage)
            dst = os.path.normpath(os.path.join(a.dir, rel))
            os.makedirs(dst, exist_ok=True)
            for f in names:
                s, d = os.path.join(dirpath, f), os.path.join(dst, f)
                # whole seconds: the Actions cache and zip artifacts do not keep the fraction
                if os.path.exists(d) and int(os.path.getmtime(d)) > int(os.path.getmtime(s)):
                    older += 1
                    continue
                os.replace(s, d)
        if older:
            log(f'{older} file(s) kept: the copy already in {a.dir} is newer')
        log(f'hit: {a.ref}, {n} files in {time.time() - t0:.0f} s')
        set_output(a.output, 'true')
        return 0
    except TimeoutError as e:
        return miss(f'{e} ({a.max_seconds} s)', 'timeout')
    except (OSError, tarfile.TarError, EOFError) as e:
        return miss(f'could not be restored: {e}')
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(stage, ignore_errors=True)


def cmd_prune(a):
    """Delete package versions without a tag (each push moves its tag to a new version) that are older than
    --hours, so a pull that resolved the tag a moment ago still finds its blobs."""
    import datetime
    import json
    owner = os.environ.get('GITHUB_REPOSITORY_OWNER', '')
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=a.hours)
    for base in (f'orgs/{owner}', f'users/{owner}'):
        r = subprocess.run(['gh', 'api', '--paginate', f'{base}/packages/container/{a.package}/versions?per_page=100'],
                           capture_output=True, text=True)
        if r.returncode == 0:
            break
    else:
        log(f'prune: package {a.package} not listed ({r.stderr.strip()[:200]}): nothing deleted')
        return 0
    versions = json.loads(r.stdout.replace('][', ','))
    gone = kept = 0
    for v in versions:
        tags = v.get('metadata', {}).get('container', {}).get('tags', [])
        upd = datetime.datetime.fromisoformat(v['updated_at'].replace('Z', '+00:00'))
        if tags or upd > cutoff:
            kept += 1
            continue
        d = subprocess.run(['gh', 'api', '-X', 'DELETE', f'{base}/packages/container/{a.package}/versions/{v["id"]}'],
                           capture_output=True, text=True)
        if d.returncode == 0:
            gone += 1
        else:
            log(f'prune: could not delete version {v["id"]}: {d.stderr.strip()[:200]}')
            break
    log(f'prune {a.package}: {gone} untagged versions deleted, {kept} kept (sum {gone + kept} of {len(versions)})')
    return 0


class ConcatReader:
    def __init__(self, paths):
        self.paths, self.f = list(paths), None

    def read(self, n=-1):
        while True:
            if self.f is None:
                if not self.paths:
                    return b''
                self.f = open(self.paths.pop(0), 'rb')
            data = self.f.read(n)
            if data:
                return data
            self.f.close()
            self.f = None


def tracked(root):
    """{path relative to root: blob id} of every tracked file (git index)."""
    out = subprocess.run(['git', '-C', root, 'ls-files', '-s', '-z'], capture_output=True, check=True).stdout
    res = {}
    for rec in out.split(b'\0'):
        if not rec:
            continue
        meta, path = rec.split(b'\t', 1)
        mode, blob, _ = meta.split(b' ')
        if mode.startswith(b'160'):  # submodule entry
            continue
        res[path.decode('utf-8', 'surrogateescape')] = blob.decode()
    return res


def cmd_mtimes_save(a):
    files = tracked(a.root)
    os.makedirs(a.target, exist_ok=True)
    tmp = os.path.join(a.target, MANIFEST + '.tmp')
    n = 0
    with open(tmp, 'w', encoding='utf-8', errors='surrogateescape') as f:
        for path, blob in sorted(files.items()):
            try:
                ns = os.stat(os.path.join(a.root, path)).st_mtime_ns
            except OSError:
                continue
            f.write(f'{blob} {ns} {path}\n')
            n += 1
    os.replace(tmp, os.path.join(a.target, MANIFEST))
    log(f'mtimes of {n} tracked files saved in {a.target}')
    return 0


def cmd_mtimes_restore(a):
    man = os.path.join(a.target, MANIFEST)
    if not os.path.exists(man):
        log(f'no {MANIFEST} in {a.target}: every file keeps its checkout time')
        return 0
    files = tracked(a.root)
    same = changed = 0
    restored = {}  # path -> restored mtime (ns)
    dirty = set()  # paths changed, gone or new: their directories keep the checkout time
    with open(man, encoding='utf-8', errors='surrogateescape') as f:
        for line in f:
            blob, ns, path = line.rstrip('\n').split(' ', 2)
            if files.get(path) != blob:
                changed += 1
                dirty.add(path)
                continue
            p = os.path.join(a.root, path)
            try:
                st = os.stat(p)
                os.utime(p, ns=(st.st_atime_ns, int(ns)))
                restored[path] = int(ns)
                same += 1
            except OSError:
                changed += 1
                dirty.add(path)
    dirty.update(p for p in files if p not in restored)
    new = len(files) - same - changed
    log(f'{same} unchanged files got their build-time mtime back; {changed} changed or gone, '
        f'{max(new, 0)} new keep the checkout time (sum {same + changed + max(new, 0)})')
    # Directories: a checkout gives every directory the checkout time, and cargo's rerun-if-changed on a
    # directory (upstream/, compat/ in 2877 build.rs) takes the newest mtime of every entry below it,
    # directories included. So every C algorithm was rebuilt in every run (CI 48316432811: wasm, miri and
    # symbols compiled the same algorithms as the run before, alphabetically, until the deadline). Each
    # directory gets the newest restored mtime below it; one that holds a changed, gone or new file (at any
    # depth) keeps the checkout time, so a real change still reruns the build script.
    def parents(path):
        d = os.path.dirname(path)
        while d:
            yield d
            d = os.path.dirname(d)
    keep = {d for p in dirty for d in parents(p)}
    newest = {}
    for path, ns in restored.items():
        for d in parents(path):
            if d not in keep and newest.get(d, -1) < ns:
                newest[d] = ns
    dirs = 0
    for d, ns in newest.items():
        try:
            st = os.stat(os.path.join(a.root, d))
            os.utime(os.path.join(a.root, d), ns=(st.st_atime_ns, ns))
            dirs += 1
        except OSError:
            pass
    log(f'{dirs} directories got the newest mtime below them; {len(keep)} with a change keep the checkout time')
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('pull')
    p.add_argument('ref')
    p.add_argument('dir')
    p.add_argument('--output')
    p.add_argument('--work', default=None, help='scratch directory (default: system temp)')
    p.add_argument('--max-seconds', type=int, default=0, help='a pull that takes longer is a miss (0: no limit)')
    p = sub.add_parser('push')
    p.add_argument('ref')
    p.add_argument('dir')
    p.add_argument('--if-changed')
    p.add_argument('--output', help='step output NAME=true when the registry holds DIR after this call')
    p.add_argument('--part-mb', type=int, default=1024)
    p.add_argument('--max-seconds', type=int, default=1500,
                   help='packing plus upload; past it the push gives up and the registry keeps its copy (0: no limit)')
    p.add_argument('--work', default=None)
    p = sub.add_parser('prune')
    p.add_argument('package')
    p.add_argument('--hours', type=float, default=2)
    for name in ('mtimes-save', 'mtimes-restore'):
        p = sub.add_parser(name)
        p.add_argument('target')
        p.add_argument('--root', default='.')
    p = sub.add_parser('trim')
    p.add_argument('dir')
    p.add_argument('--keep', type=int, default=2)
    p.add_argument('--min-mb', type=int, default=50)
    a = ap.parse_args()
    return {'pull': cmd_pull, 'push': cmd_push, 'prune': cmd_prune, 'trim': cmd_trim, 'mtimes-save': cmd_mtimes_save,
            'mtimes-restore': cmd_mtimes_restore}[a.cmd](a)


if __name__ == '__main__':
    sys.exit(main())
