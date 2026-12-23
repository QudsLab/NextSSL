#!/usr/bin/env python3
"""Can CI publish CommonSSL and TinySSL to every registry now? (ci.yml, job publish-preflight; publishes nothing)

    python3 tools/publish_preflight.py          names and versions on the registries; secrets as far as they are in the
                                                environment (HEX_API_KEY, LUAROCKS_API_KEY, RUST_KEY, NPM_TOKEN,
                                                MAVEN_GPG_KEY, NUGET_USER). No secret is ever printed.
    python3 tools/publish_preflight.py --gate   exit 1 when a registry is not ready

States: ready = the publish job can run; owner = a step only the owner can do comes first (docs/REGISTRY_SETUP.md).
"""
import concurrent.futures
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import release_info  # noqa: E402

PRODUCTS = ('commonssl', 'tinyssl')


def secret(name):
    return os.environ.get(name, '').lstrip('\ufeff').strip()


def get(url, headers=None):
    """HTTP status and body; status 0 when the server cannot be reached."""
    req = urllib.request.Request(url, headers={'User-Agent': 'nextssl-ci', **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, ''
    except OSError:
        return 0, ''


def exists(url):
    status, _ = get(url)
    if status not in (200, 404):
        raise RuntimeError(f'HTTP {status}')
    return status == 200


def missing(url):
    return [p for p in PRODUCTS if not exists(url.format(p=p))]


def npm():
    new = missing('https://registry.npmjs.org/{p}')
    if not new:
        return True, 'names exist (trusted publisher: npmjs.com, package settings)'
    if secret('NPM_TOKEN'):
        status, _ = get('https://registry.npmjs.org/-/whoami', {'Authorization': 'Bearer ' + secret('NPM_TOKEN')})
        return status == 200, 'first publish with NPM_TOKEN' if status == 200 else f'npm refuses NPM_TOKEN (HTTP {status})'
    return False, f'{", ".join(new)}: first version needs the secret NPM_TOKEN'


def jsr():
    for p in PRODUCTS:
        status, body = get(f'https://jsr.io/api/scopes/qudslab/packages/{p}')
        repo = (json.loads(body).get('githubRepository') or {}) if status == 200 else {}
        if (repo.get('owner'), repo.get('name')) != ('QudsLab', 'NextSSL'):
            return False, f'@qudslab/{p} is not linked to QudsLab/NextSSL'
    return True, 'both packages are linked to QudsLab/NextSSL (OIDC)'


def crates():
    if not secret('RUST_KEY'):
        return False, 'secret RUST_KEY is not set'
    return True, 'RUST_KEY is set; crates.io has no call that tests a token'


def packagist():
    norepo = [p for p in PRODUCTS if get(f'https://raw.githubusercontent.com/QudsLab/{p}-php/HEAD/composer.json')[0] != 200]
    if norepo:
        return False, 'no mirror repository: ' + ', '.join(f'QudsLab/{p}-php' for p in norepo)
    new = [p for p in PRODUCTS if not (exists(f'https://repo.packagist.org/p2/qudslab/{p}.json')
                                       or exists(f'https://repo.packagist.org/p2/qudslab/{p}~dev.json'))]
    return not new, ('submit on packagist.org: ' + ', '.join(f'https://github.com/QudsLab/{p}-php' for p in new) if new
                     else 'mirrors are submitted')


def pub():
    new = missing('https://pub.dev/api/packages/{p}')
    return not new, f'{", ".join(new)}: first version by hand (bindings/first-publish-dart.ps1)' if new else 'names exist (OIDC)'


def gems():
    new = missing('https://rubygems.org/api/v1/versions/{p}.json')
    return not new, (f'{", ".join(new)}: add a pending trusted publisher within 12 hours before the publish run' if new
                     else 'names exist (OIDC)')


def hexpm():
    key = secret('HEX_API_KEY')
    if not key:
        return False, 'secret HEX_API_KEY is not set'
    status, _ = get('https://hex.pm/api/auth?domain=api&resource=write', {'Authorization': key})
    return status in (200, 204), ('the key may publish; each version is staged until the owner approves it'
                                  if status in (200, 204) else f'hex.pm refuses HEX_API_KEY (HTTP {status})')


def luarocks():
    key = secret('LUAROCKS_API_KEY')
    if not key:
        return False, 'secret LUAROCKS_API_KEY is not set'
    status, body = get(f'https://luarocks.org/api/1/{key}/status')
    ok = status == 200 and 'user_id' in body
    return ok, 'the key works' if ok else f'luarocks.org refuses LUAROCKS_API_KEY (HTTP {status})'


CHECKS = {
    'npm': npm, 'JSR': jsr, 'Go': lambda: (True, 'a git tag, no account'), 'crates.io': crates, 'Packagist': packagist,
    'pub.dev': pub, 'RubyGems': gems, 'Hex': hexpm, 'LuaRocks': luarocks,
    'apt': lambda: (bool(secret('MAVEN_GPG_KEY')), 'signing key is set' if secret('MAVEN_GPG_KEY')
                    else 'secret MAVEN_GPG_KEY is not set'),
}


def run(check):
    try:
        return check()
    except (RuntimeError, ValueError) as e:
        return False, f'not checked: {e}'


def main():
    if sys.argv[1:] not in ([], ['--gate']):
        sys.exit(__doc__)
    print(f'CommonSSL and TinySSL {release_info.load()[0]}')
    with concurrent.futures.ThreadPoolExecutor(10) as ex:
        results = dict(zip(CHECKS, ex.map(run, CHECKS.values())))
    lines = [f'{name:<11}{"ready" if ok else "owner":<7}{text}' for name, (ok, text) in results.items()]
    print('\n'.join(lines))
    bad = [name for name, (ok, _) in results.items() if not ok]
    print(f'{len(results) - len(bad)} of {len(results)} registries ready')
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as f:
            f.write('```\n' + '\n'.join(lines) + '\n```\n')
    if bad and sys.argv[1:]:
        sys.exit('::error::not ready: ' + ', '.join(bad))


if __name__ == '__main__':
    main()
