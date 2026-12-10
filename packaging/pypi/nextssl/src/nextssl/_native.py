"""Locate, download (once) and load the NextSSL native library of this release."""
import hashlib
import io
import os
import pathlib
import platform
import sys
import tarfile
import tempfile
import urllib.request

from . import _release

_LIBNAMES = {'linux': 'libnextssl_ffi.so', 'macos': 'libnextssl_ffi.dylib', 'windows': 'nextssl_ffi.dll'}


def platform_name():
    """GitHub release platform name for this interpreter, e.g. linux-x64."""
    osname = {'linux': 'linux', 'darwin': 'macos', 'win32': 'windows'}.get(sys.platform)
    machine = platform.machine().lower()
    arch = {'x86_64': 'x64', 'amd64': 'x64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(machine)
    name = f'{osname}-{arch}'
    if osname is None or arch is None or name not in _release.ASSETS:
        raise OSError(f'nextssl {_release.VERSION}: no prebuilt library for {sys.platform}/{machine}; '
                      f'supported: {", ".join(sorted(k for k in _release.ASSETS if not k.endswith("-copyleft")))}')
    return name


def cache_dir():
    base = os.environ.get('NEXTSSL_CACHE')
    if base:
        return pathlib.Path(base)
    if sys.platform == 'win32':
        return pathlib.Path(os.environ.get('LOCALAPPDATA') or pathlib.Path.home() / 'AppData/Local') / 'nextssl'
    if sys.platform == 'darwin':
        return pathlib.Path.home() / 'Library/Caches/nextssl'
    return pathlib.Path(os.environ.get('XDG_CACHE_HOME') or pathlib.Path.home() / '.cache') / 'nextssl'


def _download(url):
    req = urllib.request.Request(url, headers={'User-Agent': f'nextssl-python/{_release.VERSION}'})
    with urllib.request.urlopen(req, timeout=600) as r:  # noqa: S310 (fixed https URL of the release)
        return r.read()


def library_path(copyleft=False):
    """Path of the native library, downloading and verifying the release archive on first use.

    NEXTSSL_LIBRARY overrides it with a library you built or downloaded yourself.
    """
    override = os.environ.get('NEXTSSL_LIBRARY')
    if override:
        return pathlib.Path(override)
    plat = platform_name()
    key = plat + ('-copyleft' if copyleft else '')
    archive, sha = _release.ASSETS[key]
    libname = _LIBNAMES[plat.split('-')[0]]
    dest = cache_dir() / _release.VERSION / key
    lib = dest / libname
    if lib.is_file() and (dest / 'SHA256').is_file() and (dest / 'SHA256').read_text().strip() == sha:
        return lib
    data = _download(f'{_release.BASE_URL}/{archive}')
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        raise OSError(f'nextssl: {archive} has SHA-256 {got}, expected {sha}; not loaded')
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
        members = {pathlib.PurePosixPath(m.name).name: m for m in tar.getmembers() if m.isfile()}
        for name in (libname, 'LICENSE', 'BUILD_INFO.txt'):
            m = members.get(name)
            if m is None:
                if name == libname:
                    raise OSError(f'nextssl: {archive} holds no {libname}')
                continue
            src = tar.extractfile(m)
            fd, tmp = tempfile.mkstemp(dir=dest)
            with os.fdopen(fd, 'wb') as f:
                f.write(src.read())
            os.replace(tmp, dest / name)
    (dest / 'SHA256').write_text(sha + '\n')
    return lib
