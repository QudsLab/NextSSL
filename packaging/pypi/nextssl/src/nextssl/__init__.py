"""NextSSL (Next Superset Security Library) for Python.

An open, programmable archive of cryptographic algorithms, post-quantum first. This package loads the NextSSL
native library of the same release (downloaded once from the GitHub release and checked against the SHA-256
built into this package) and calls its C ABI with ctypes.

    import nextssl
    nextssl.hash('sha3-256', b'abc')
    nextssl.hash_label(b'abc')                 # 'nxh1:sha3-512:...', names its algorithm
    pk, sk = nextssl.kem_keygen('ml-kem-768')
    ct, ss = nextssl.kem_encaps('ml-kem-768', pk)
    with nextssl.Signer('ml-dsa-65', sign_sk) as s: sig = s.sign(b'message')
    nextssl.call('root_hash_with', 'md5', None, b'abc')     # legacy/research tiers: root_* calls

Every C function is reachable as nextssl.call('<name without nextssl_>', ...); see the C ABI reference
(USAGE.md in the release archives). Early development: not audited, not for production.
"""
import json as _json

from ._easy import (Signer, decrypt, default_algorithm, encrypt, hash_label, hash_label_verify, kem_decaps,
                    kem_encaps, kem_keygen, mac, random, sign, sign_keygen, verify)
from ._ffi import Library, NextsslError, library
from ._native import platform_name
from ._release import VERSION as __version__

__all__ = ['__version__', 'NextsslError', 'Library', 'library', 'call', 'hash', 'hash_label',
           'hash_label_verify', 'default_algorithm', 'algorithms', 'info',
           'abi_version', 'platform_name', 'random', 'mac', 'encrypt', 'decrypt', 'kem_keygen', 'kem_encaps',
           'kem_decaps', 'sign_keygen', 'sign', 'verify', 'Signer']


def call(name, *args, copyleft=False):
    """Call nextssl_<name> (see Library.call). copyleft=True uses the library with the GPL/LGPL algorithms."""
    return library(copyleft).call(name, *args)


def hash(alg, data, params=None):  # noqa: A001 (mirrors the C ABI name)
    """Digest of `data` with a safe/standard hash algorithm."""
    return call('hash_with', alg, params, data)[0]


def algorithms(kind=None, copyleft=False):
    """Every algorithm of the library as a list of dicts (optionally of one kind, e.g. 'kem')."""
    return _json.loads(call('algorithms_json', kind, copyleft=copyleft)[0])['algorithms']


def info(alg, copyleft=False):
    """Metadata of one algorithm."""
    return _json.loads(call('algorithm_info_json', alg, copyleft=copyleft)[0])


def abi_version():
    return call('abi_version')
