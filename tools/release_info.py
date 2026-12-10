#!/usr/bin/env python3
"""Release values for the CI release jobs (release.toml and Cargo.toml).

    python3 tools/release_info.py --check   exit 1 when release.toml or the Cargo.toml version is invalid (guard)
    python3 tools/release_info.py <key>     print one value:
        version   crates/nextssl-ffi/Cargo.toml [package] version (also in nextssl-wasm), e.g. 0.0.2
        tag       v<version>
        stage     pre-release | release
        label     text for the release title (may be empty)
        note      free text for the release notes
"""
import os
import re
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGES = ('pre-release', 'release')


def load():
    with open(os.path.join(ROOT, 'release.toml'), 'rb') as f:
        cfg = tomllib.load(f)
    if cfg.get('stage') not in STAGES:
        sys.exit(f'release.toml: stage must be one of {STAGES}, got {cfg.get("stage")!r}')
    for k in ('label', 'note'):
        if not isinstance(cfg.get(k, ''), str):
            sys.exit(f'release.toml: {k} must be a string')
    # The release version lives only in the shipped crates; [workspace.package] is a fixed internal version so a
    # release does not recompile every crate (see Cargo.toml).
    versions = {}
    for crate in ('nextssl-ffi', 'nextssl-wasm'):
        with open(os.path.join(ROOT, 'crates', crate, 'Cargo.toml'), 'rb') as f:
            versions[crate] = tomllib.load(f).get('package', {}).get('version')
    version = versions['nextssl-ffi']
    if not isinstance(version, str) or not re.fullmatch(r'\d+\.\d+\.\d+', version):
        sys.exit(f'crates/nextssl-ffi/Cargo.toml version must be X.Y.Z, got {version!r}')
    if versions['nextssl-wasm'] != version:
        sys.exit(f'crates/nextssl-wasm/Cargo.toml version {versions["nextssl-wasm"]!r} must equal nextssl-ffi {version!r}')
    return version, cfg


def main():
    args = sys.argv[1:]
    version, cfg = load()
    if args == ['--check']:
        print(f'release info ok: version {version}, stage {cfg["stage"]}, label {cfg.get("label", "")!r}')
        return
    if len(args) != 1:
        sys.exit(__doc__)
    key = args[0]
    if key == 'version':
        print(version)
    elif key == 'tag':
        print(f'v{version}')
    elif key in ('stage', 'label', 'note'):
        print(cfg.get(key, ''))
    else:
        sys.exit(f'unknown key {key!r}')


if __name__ == '__main__':
    main()
