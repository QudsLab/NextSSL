#!/usr/bin/env python3
"""Regenerate the OpenSSL perlasm output of an `-ossl` crate and compare it with generated/.

    python tools/ossl_asm_gen.py algos/mode/aes-xts/aes-256-xts-ossl          # compare (exit 1 on a difference)
    python tools/ossl_asm_gen.py algos/mode/aes-xts/aes-256-xts-ossl --write  # rewrite generated/

Every generated/<base>-<flavour>.S comes from the one upstream/**/<base>.pl (verbatim OpenSSL): `perl <base>.pl
<flavour> <out>`, with CC set to a clang (NEXTSSL_CLANG, else `clang` on PATH; some scripts emit their AVX-512 code
only for a new enough assembler). When the crate has generated/GAS, CC is tools/perlasm_gas.sh instead, which
answers the scripts' assembler probe like GNU as 2.42 (OpenSSL's Linux build), so scripts that judge only by the
assembler version (chacha-x86_64.pl, poly1305-x86_64.pl) emit their AVX-512 paths too. The perlasm translators (upstream/crypto/perlasm) are found by the scripts
themselves through their relative paths. Needs perl. Standard library only.
"""
import difflib
import os
import pathlib
import subprocess
import sys
import tempfile


SCRIPT_OF = {'sha256-x86_64': 'sha512-x86_64'}


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    crate = pathlib.Path(sys.argv[1]).resolve()
    write = '--write' in sys.argv
    gen = crate / 'generated'
    env = dict(os.environ, CC=os.environ.get('NEXTSSL_CLANG', 'clang'))
    if (crate / 'generated' / 'GAS').exists():
        gas = pathlib.Path(__file__).resolve().parent / 'perlasm_gas.sh'
        env['CC'] = f'sh {gas.as_posix()}'

    bad = 0
    outs = sorted(gen.glob('*.S'))
    if not outs:
        sys.exit(f'{gen}: no .S files')
    with tempfile.TemporaryDirectory(dir=os.environ.get('NEXTSSL_TMP')) as tmp:
        for out in outs:
            base, flavour = out.stem.rsplit('-', 1)
            # OpenSSL's crypto/sha/build.info writes sha256-x86_64.s with sha512-x86_64.pl (the output name picks SHA-256).
            pls = list((crate / 'upstream').rglob(f'{SCRIPT_OF.get(base, base)}.pl'))
            if len(pls) != 1:
                sys.exit(f'{out.name}: expected one upstream/**/{base}.pl, found {len(pls)}')
            fresh = pathlib.Path(tmp) / out.name
            subprocess.run(['perl', str(pls[0]), flavour, str(fresh)], check=True, env=env)
            new = fresh.read_bytes()
            if write:
                out.write_bytes(new)
            elif new != out.read_bytes():
                bad += 1
                diff = difflib.unified_diff(out.read_text(errors='replace').splitlines(),
                                            new.decode(errors='replace').splitlines(),
                                            str(out), 'regenerated', lineterm='', n=1)
                print('\n'.join(list(diff)[:20]))
    print(f'ossl_asm_gen: {len(outs)} files, {bad} differ' + (' (rewritten)' if write else ''))
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
