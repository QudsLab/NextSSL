#!/usr/bin/env python3
"""NextSSL, CommonSSL and TinySSL have one version in every package (owner decision 2026-12-17).

    python3 tools/version_check.py             the NextSSL packages in bindings/ against crates/nextssl-ffi/Cargo.toml
    python3 tools/version_check.py PKG         also the product packages that tools/product_lang.py wrote to PKG
    python3 tools/version_check.py --live      what each registry serves today (network); a report, never an error

A package that is missing, or whose manifest has another version, is an error.
"""
import concurrent.futures
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tools'))
import release_info  # noqa: E402

TITLE = {'tinyssl': 'TinySSL', 'commonssl': 'CommonSSL'}
PLATFORMS = ('linux-x64', 'linux-arm64', 'windows-x64', 'windows-arm64', 'macos-arm64')
# file, pattern whose first group is the version
OWN = [
    ('bindings/go/abi.json', r'"version": "([^"]+)"'),
    ('bindings/rust/Cargo.toml', r'(?m)^version = "([^"]+)"'),
    ('bindings/rust/src/abi.txt', r'(?m)^version (\S+)'),
    ('bindings/php/src/abi.json', r'"version": "([^"]+)"'),
    ('bindings/java/pom.xml', r'<version>([^<]+)</version>'),
    ('bindings/dart/pubspec.yaml', r'(?m)^version: (\S+)'),
    ('bindings/elixir/mix.exs', r'@version "([^"]+)"'),
    ('bindings/elixir/lib/nextssl/abi.ex', r'def version, do: "([^"]+)"'),
    ('bindings/lua/nextssl/abi.lua', r'version = "([^"]+)"'),
    ('bindings/lua/nextssl.rockspec', r'release = "([^"]+)"'),
]


def product_files(p, ver):
    t = TITLE[p]
    rows = [
        (f'nuget/{p}/{t}.csproj', r'<Version>([^<]+)</Version>'),
        (f'maven/{p}/pom.xml', r'<version>([^<]+)</version>'),
        (f'lua/{p}-{ver}-1.rockspec', r'release = "([^"]+)"'),
        (f'dart/{p}/pubspec.yaml', r'(?m)^version: (\S+)'),
        (f'go/{p}/abi.json', r'"version": "([^"]+)"'),
        (f'crates/{p}/{p}/Cargo.toml', r'(?m)^version = "([^"]+)"'),
        (f'crates/{p}/{p}/src/abi.txt', r'(?m)^version (\S+)'),
        (f'php/{p}/src/abi.json', r'"version": "([^"]+)"'),
        (f'hex/{p}/mix.exs', r'@version "([^"]+)"'),
        (f'hex/{p}/lib/{p}/abi.ex', r'def version, do: "([^"]+)"'),
        (f'npm/{p}/package.json', r'"version": "([^"]+)"'),
        (f'npm/{p}/mod.js', r"export const version = '([^']+)'"),
        (f'jsr/{p}/jsr.json', r'"version": "([^"]+)"'),
        (f'jsr/{p}/mod.js', r"export const version = '([^']+)'"),
    ]
    for q in PLATFORMS:
        rows.append((f'gem/{p}/{q}/lib/{p}/abi.txt', r'(?m)^version (\S+)'))
        rows.append((f'crates/{p}/{p}-{q}/Cargo.toml', r'(?m)^version = "([^"]+)"'))
        rows.append((f'crates/{p}/{p}/Cargo.toml', rf'(?m)^{p}-{q} = {{ version = "=([^"]+)"'))
    return rows


def check(base, rows, ver):
    bad = 0
    for rel, pattern in rows:
        f = base / rel
        m = re.search(pattern, f.read_text(encoding='utf-8')) if f.is_file() else None
        if m and m.group(1) == ver:
            continue
        bad += 1
        print(f'::error::version_check: {rel}: ' + (f'version {m.group(1)}, expected {ver}' if m else
                                                    'no version found' if f.is_file() else 'missing'))
    return bad


def live(ver):
    def get(url, pick):
        req = urllib.request.Request(url, headers={'User-Agent': 'nextssl-ci'})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return pick(r.read().decode('utf-8', 'replace')) or '-'
        except urllib.error.HTTPError as e:
            return '-' if e.code in (400, 404, 410) else f'HTTP {e.code}'
        except OSError as e:
            return type(e).__name__

    def key(*path):
        def pick(text):
            v = json.loads(text)
            for k in path:
                v = v[k]
            return v
        return pick

    def newest(text):
        found = re.findall(r'<version>([^<]+)</version>', text)
        return found[-1] if found else None

    def packagist(name):
        return lambda text: json.loads(text)['packages'][name][0]['version'].lstrip('v')

    def registries(p):
        gomod = 'bindings/go' if p == 'nextssl' else p
        tag = f'v{ver}' if p == 'nextssl' else f'{p}-v{ver}'
        rock = f'https://luarocks.org/{p}-{ver}-1.rockspec'
        return {
            'GitHub release': (f'https://api.github.com/repos/QudsLab/NextSSL/releases/tags/{tag}', lambda t: ver),
            'PyPI': (f'https://pypi.org/pypi/{p}/json', key('info', 'version')),
            'npm': (f'https://registry.npmjs.org/{p}/latest', key('version')),
            'JSR': (f'https://jsr.io/@qudslab/{p}/meta.json', key('latest')),
            'Go': (f'https://proxy.golang.org/github.com/!quds!lab/!next!s!s!l/{gomod}/@latest',
                   lambda t: key('Version')(t).lstrip('v')),
            'crates.io': (f'https://crates.io/api/v1/crates/{p}', key('crate', 'max_version')),
            'NuGet': (f'https://api.nuget.org/v3-flatcontainer/{p}/index.json', lambda t: key('versions')(t)[-1]),
            'Maven Central': (f'https://repo1.maven.org/maven2/io/github/qudslab/{p}/maven-metadata.xml', newest),
            'Packagist': (f'https://repo.packagist.org/p2/qudslab/{p}.json', packagist(f'qudslab/{p}')),
            'pub.dev': (f'https://pub.dev/api/packages/{p}', key('latest', 'version')),
            'RubyGems': (f'https://rubygems.org/api/v1/versions/{p}/latest.json',
                         lambda t: key('version')(t).replace('unknown', '-')),
            'Hex': (f'https://hex.pm/api/packages/{p}', key('latest_version')),
            'LuaRocks': (rock, lambda t: ver),
            'apt': ('https://github.com/QudsLab/NextSSL/releases/latest/download/Packages',
                    lambda t: (re.search(rf'(?m)^Package: {p}\n(?:.+\n)*?Version: (\S+)', t) or [None, None])[1]),
        }
    names = ('nextssl', 'commonssl', 'tinyssl')
    jobs = {(r, p): u for p in names for r, u in registries(p).items()}
    with concurrent.futures.ThreadPoolExecutor(12) as ex:
        got = dict(zip(jobs, ex.map(lambda u: get(*u), jobs.values())))
    print(f'{"registry":<18}' + ''.join(f'{p:<14}' for p in names))
    for r in registries('nextssl'):
        print(f'{r:<18}' + ''.join(f'{got[r, p]:<14}' for p in names))
    print(f'{sum(v == ver for v in got.values())} of {len(got)} serve {ver}')


def main():
    args = sys.argv[1:]
    if len(args) > 1 or args[:1] in (['-h'], ['--help']):
        sys.exit(__doc__)
    ver = release_info.load()[0]
    if args == ['--live']:
        return live(ver)
    bad, n = check(ROOT, OWN, ver), len(OWN)
    if args:
        pkg = pathlib.Path(args[0])
        for p in TITLE:
            rows = product_files(p, ver)
            bad, n = bad + check(pkg, rows, ver), n + len(rows)
    if bad:
        sys.exit(f'version_check: {bad} of {n} places differ from {ver}')
    print(f'version_check: {n} places, all {ver}')


main()
