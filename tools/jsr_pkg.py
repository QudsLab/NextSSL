#!/usr/bin/env python3
"""Assemble the JSR package @qudslab/nextssl from the release archives.

    python3 tools/jsr_pkg.py DIST OUT   copy packaging/jsr/nextssl to OUT and add nextssl.js and wasm-index.json
                                        from DIST/nextssl-<version>-wasm-algos.tar.gz, plus jsr.json and LICENSE
"""
import json
import pathlib
import shutil
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tools'))
import release_info  # noqa: E402


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    dist, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    ver = release_info.load()[0]
    arc = dist / f'nextssl-{ver}-wasm-algos.tar.gz'
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(ROOT / 'packaging/jsr/nextssl', out)
    shutil.copy(ROOT / 'LICENSE', out / 'LICENSE')
    want = {'nextssl.js', 'wasm-index.json'}
    with tarfile.open(arc, 'r:gz') as tar:
        for m in tar.getmembers():
            name = pathlib.PurePosixPath(m.name).name
            if m.isfile() and name in want and len(pathlib.PurePosixPath(m.name).parts) == 2:
                (out / name).write_bytes(tar.extractfile(m).read())
                want.discard(name)
    if want:
        sys.exit(f'jsr_pkg: {arc} holds no {", ".join(sorted(want))}')
    idx = json.loads((out / 'wasm-index.json').read_text(encoding='utf-8'))
    n = len(idx['modules']) if isinstance(idx, dict) and 'modules' in idx else 0
    if n == 0:
        sys.exit('jsr_pkg: wasm-index.json has no "modules" list')
    (out / 'jsr.json').write_text(json.dumps({
        'name': '@qudslab/nextssl', 'version': ver, 'license': 'Apache-2.0', 'exports': './mod.js',
        'publish': {'include': ['mod.js', 'mod.d.ts', 'nextssl.js', 'wasm-index.json', 'README.md', 'LICENSE']},
    }, indent=2) + '\n', encoding='utf-8', newline='\n')
    print(f'jsr_pkg: @qudslab/nextssl {ver}, {n} modules indexed')


if __name__ == '__main__':
    main()
