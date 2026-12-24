"""Tier sweep: set the tier of every `candidate` algorithm from its evidence and from what the algorithm is.

  python tools/tier_sweep.py            # report what would change
  python tools/tier_sweep.py --write    # edit algo.toml (then run cargo xtask gen and the generators)

Rules (REBUILD_PLAN.md section 3; owner rule: no candidate is a resting place, the tier comes from evidence):
  1. evidence `pending` / `upstream-limited`: stays `candidate` (the proof is not complete).
  2. family (or id) with a public practical break, or a non-cryptographic PRNG: `broken`.
  3. obsolete but still needed for compatibility: `legacy`.
  4. standardised family (FIPS/SP/RFC/ISO/IEC/3GPP/national standard): `standard` when published vectors pass
     (evidence `kat`); with own round-trip tests only it stays `candidate` until the published vectors are
     replayed, because `standard` makes it reachable from the safe API.
  5. everything else (competition submissions, superseded rounds, academic designs, drafts): `research`
     (root API only, like `candidate`), evidence `kat` or `self-tested`.
Only rows whose tier is `candidate` are touched.
"""
import json
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Public practical breaks (key recovery, forgery or distinguishers that defeat the design goal), and PRNGs that
# were never meant to be cryptographic.
BROKEN_FAMILIES = {
    # KEM / PKE
    'sikep434comp', 'sikep503comp', 'sikep610comp', 'sikep751comp',  # SIDH key recovery (Castryck-Decru 2022)
    'hila5', 'hila5-r1', 'edon-k', 'cfpkm', 'hk17', 'dags', 'compactlwe-r1', 'giophantus-r1', 'guessagain-r1',
    'srtpi-r1', 'mcnie3q1281', 'mcnie3q1282', 'mcnie3q1921', 'mcnie3q1922', 'mcnie3q2561', 'mcnie3q2562',
    'mcnie4q1281', 'mcnie4q1282', 'mcnie4q1921', 'mcnie4q1922', 'mcnie4q2561', 'mcnie4q2562',
    # signatures
    'rainbow',  # Beullens 2022
    'gemss', 'gemss128', 'gemss192', 'gemss256', 'bluegemss128', 'bluegemss192', 'bluegemss256',
    'redgemss128', 'redgemss192', 'redgemss256',  # MinRank key recovery (Tao-Petzoldt-Ding 2021)
    'luov', 'dme-sign', 'dme-sign-r1', 'walnutdsa', 'drs', 'himq-3', 'mqqsig', 'mqqsig192', 'mqqsig224',
    'mqqsig256', 'xifrat1-sign-i', 'kaz-sign', 'eaglesign', 'ehtv', 'ehtv3', 'fuleeca', 'enhanced-pqsigrm',
    'vox-r1', 'racoss-r1',
    # symmetric
    'feal', 'keeloq', 'macguffin', 'newdes', 'hitag2', 'gea', 'comp128', 'snefru', 'vest', 'py', 'mir-1',
    'achterbahn', 'edon80', 'f-fcsr', 'hermes8', 'tsc', 'lex', 'abc',
    # non-cryptographic PRNGs (predictable from their output)
    'mersenne-twister', 'xorshift', 'xoshiro', 'pcg', 'splitmix', 'sfc',
}
LEGACY_FAMILIES = {'sha1', 'seal', 'kasumi', 'multi2', '3way', 'openpgp-s2k', 'pkcs12kdf', 'sunmd5'}
LEGACY_IDS = {'whirlpool-0', 'whirlpool-t', 'dh-modp1024', 'dh-modp1536'}
RESEARCH_IDS = {'snow-v', 'zuc-256', 'dstu4145-m163-pb-test'}  # drafts / test parameters inside a standard family

STANDARD_FAMILIES = {
    # signatures: SP 800-208 / RFC 8391 / RFC 8554, ISO/IEC 14888-3, RFC 6979, RFC 8032, DSTU 4145, RFC 6507
    'lms', 'hss', 'xmss', 'xmssmt', 'decdsa', 'ecdsa', 'ecgdsa', 'eckcdsa', 'ecsdsa', 'ecfsdsa', 'ecosdsa',
    'ecrdsa', 'eddsa', 'ed448goldilocks', 'dstu4145', 'eccsi',
    # key agreement: SP 800-56A, RFC 7919 / RFC 3526
    'dh', 'ecdh', 'ecmqv',
    # KDFs: RFC 5869 / 8446, SP 800-108, ISO/IEC 18033-2, RFC 3961/8009, ANSI X9.42, RFC 5246, RFC 4253,
    # 3GPP TS 35.206 / 35.231, GB/T 32918, R 50.1.113, RFC 9380, STB 34.101.66
    'hkdf', 'kbkdf', 'kdf1', 'kdf2', 'krb5kdf', 'x942kdf', 'tls-prf', 'ssh', 'milenage', 'tuak', 'sm2kdf',
    'gost', 'xmd', 'bake-kdf',
    # MACs / DRBGs: RFC 2104, RFC 3566, SP 800-90A, STB 34.101.47
    'hmac', 'xcbc', 'ctr', 'hash', 'brng',
    # PKE / PAKE / OPRF / hash-to-curve: RFC 9180, RFC 6508, STB 34.101.45, STB 34.101.66, RFC 9807, RFC 9382,
    # RFC 9497, RFC 9380
    'hpke', 'sakke', 'bign', 'bake', 'opaque', 'spake2', 'oprf',
    'bls12381g1', 'bls12381g2', 'edwards25519', 'edwards448', 'p256', 'p384', 'p521', 'secp256k1',
    # AEAD / modes: RFC 7253, RFC 7518, RFC 8998, RFC 6209/8269, RFC 6367, KS X 3246, RFC 9058, IEEE 1619.2,
    # GB/T 17964
    'ocb', 'aes-cbc-hmac', 'sm4-gcm', 'sm4-ccm', 'aria-gcm', 'camellia-gcm', 'lea-gcm', 'mgm', 'aes-eme2',
    'sm4-xts',
    # block / stream: ISO/IEC 29192-2, ISO/IEC 18033-3, DSTU 7624, KS X 1213, ISO/IEC 29192-3, 3GPP, DSTU 8845,
    # ISO/IEC 18033-4
    'present', 'clefia', 'hight', 'kalyna', 'lea', 'seed', 'trivium', 'snow', 'zuc', 'strumok',
    # hashes / XOFs: ISO/IEC 10118-3, DSTU 7564, KS X 3262, STB 34.101.77, ISO/IEC 29192-5, STB 34.101.31, RFC 9861
    'whirlpool', 'kupyna', 'lsh', 'bash224', 'bash256', 'bash384', 'bash512', 'photon', 'lesamnta-lw', 'belt',
    'turboshake',
    # added 2026-12-24. Modes and MACs over a crate's cipher: SP 800-38A/B/C/D/F, RFC 5794 / 6209 / 9367, RFC 3657 / 6367 /
    # 5528, GB/T 17964
    'aes-cfb', 'aes-gmac', 'aes-kw', 'cmac', 'ccm-star', 'aria-cbc', 'aria-ccm', 'aria-cfb', 'aria-ctr', 'aria-kw', 'aria-ofb',
    'camellia-cbc', 'camellia-ccm', 'camellia-cfb', 'camellia-kw', 'camellia-ofb', 'sm4-cbc', 'sm4-cfb', 'sm4-ctr',
    'sm4-ofb',
    # RFC 9380, RFC 9381, RFC 9474, RFC 3711, RFC 4851, IEEE 802.11 and RFC 6696, RFC 8009
    'curve25519', 'curve448', 'ecvrf', 'rsa-fdh-vrf', 'blind-rsa', 'srtp', 'eap', 'wifi', 'krb5kdf', 'kerberos',
    # RFC 7296, RFC 4226 / 6238 / 6287, RFC 7664, ICAO 9303, RFC 9383, RFC 8133, RFC 8236, GB/T 38635, ISO/IEC 14888-3,
    # R 1323565.1.017
    'ike', 'otp', 'dragonfly', 'pace', 'spake2plus', 'sespake', 'j-pake', 'sm9', 'kcdsa', 'kexp15',
}
# The adapter says that the scheme itself is our code (over the primitives of a crate): a port or a composition. It stays
# `candidate` until somebody independent has reviewed it, whatever its vectors say (owner decision 2026-11-08).
OUR_CODE = re.compile(r'(steps follow|no code taken from it|ported from|port of|a port\b)', re.I)
# Not security functions: a standard checksum / encoding is "standard" once its published vectors pass.
STANDARD_CATEGORIES = {'checksum', 'encoding'}


# Ids whose upstream still pulls a dependency with an open security advisory (docs/KNOWN_ISSUES.md): they stay out of
# the safe API until a fixed upstream release exists.
ADVISORY_IDS = {'oprf-p256-sha256', 'oprf-p384-sha384', 'oprf-p521-sha512', 'oprf-ristretto255-sha512'}


def decide(a, evidence, text=''):
    fam, i = a.get('family'), a['id']
    if evidence in ('pending', 'upstream-limited'):
        return 'candidate', f'evidence {evidence}'
    if i in ADVISORY_IDS:
        return 'candidate', 'a dependency has an open security advisory'
    if fam in BROKEN_FAMILIES:
        return 'broken', 'public break or non-cryptographic'
    if fam in LEGACY_FAMILIES or i in LEGACY_IDS:
        return 'legacy', 'obsolete, compatibility only'
    if OUR_CODE.search(' '.join(x[1:].strip() for x in text.splitlines() if x.startswith('#'))):
        return 'candidate', 'our own code of the scheme, needs an independent review'
    if i not in RESEARCH_IDS and (fam in STANDARD_FAMILIES or a.get('category') in STANDARD_CATEGORIES):
        if evidence == 'kat':
            return 'standard', 'standardised, published vectors pass'
        return 'candidate', 'standardised, published vectors not replayed yet'
    return 'research', f'not standardised (evidence {evidence})'


def main():
    write = '--write' in sys.argv
    ev = json.loads((ROOT / 'docs/evidence.json').read_text(encoding='utf-8'))['algorithms']
    moves, keep = Counter(), Counter()
    for t in sorted(ROOT.glob('algos/*/*/*/algo.toml')):
        text = t.read_text(encoding='utf-8')
        a = tomllib.loads(text)
        if a.get('tier') != 'candidate':
            continue
        e = ev.get(a['id'], {}).get('evidence', 'pending')
        tier, why = decide(a, e, text)
        moves[(tier, why)] += 1
        if tier == 'candidate':
            keep[a.get('family')] += 1
            continue
        if write:
            new, n = re.subn(r'(?m)^(tier\s*=\s*)"candidate"', rf'\1"{tier}"', text, count=1)
            if n != 1:
                sys.exit(f'{t}: tier line not found')
            t.write_text(new, encoding='utf-8', newline='')
    total = sum(moves.values())
    for (tier, why), n in sorted(moves.items(), key=lambda x: -x[1]):
        print(f'{n:5}  -> {tier:9} {why}')
    print(f'{total:5}  total candidate rows (sum of the lines above; unaccounted 0)')
    print('still candidate, by family:', ', '.join(f'{f} {n}' for f, n in keep.most_common()))
    if not write:
        print('(dry run; --write edits algo.toml)')


if __name__ == '__main__':
    main()
