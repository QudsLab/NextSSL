"""Named functions over the C ABI (safe/standard tiers). Each is one call of a C function documented in
docs/bindings/c-abi.md; `call` stays available for everything else. Shared by nextssl, commonssl and tinyssl."""
from ._ffi import NextsslError, library

_AUTH_FAILED = 14  # NEXTSSL_ERR_AUTHENTICATION_FAILED


def _call(name, *args):
    return library().call(name, *args)


def _check(name, *args):
    """True when the C function returns NEXTSSL_OK, False on NEXTSSL_ERR_AUTHENTICATION_FAILED, else raises."""
    try:
        _call(name, *args)
        return True
    except NextsslError as e:
        if e.code == _AUTH_FAILED:
            return False
        raise


def default_algorithm(role):
    """Id of the algorithm this library recommends for 'hash', 'aead', 'kem', 'sign' or 'pwhash'. A later release
    may recommend another one: store the id next to the data."""
    return _call('default_algorithm', role)[0].decode()


def hash_label(data, alg=None, params=None):
    """Digest as text that names its algorithm, 'nxh1:<algorithm>:<hex>[:<params>]' (alg None: the recommended
    hash). Check it with hash_label_verify, also after the recommendation has changed. Not for passwords, and not
    a signature. Format: docs/PROFILES.md."""
    return _call('hash_label', alg, params, data)[0].decode()


def hash_label_verify(label, data):
    """True when `data` matches the label, False when it does not; raises NextsslError for a malformed label or an
    algorithm that this library does not have or no longer allows."""
    return _check('hash_label_verify', label.encode(), data)


def random(n, alg='os-entropy', params=None):
    """n random bytes (the operating system's generator by default)."""
    return _call('rng_fill', alg, params, n)[0]


def mac(alg, key, data, tag_len=0, params=None):
    """MAC tag of `data` under `key` (tag_len 0: the longest the algorithm declares)."""
    return _call('mac', alg, params, key, data, tag_len)[0]


def encrypt(alg, key, nonce, plaintext, aad=b'', params=None):
    """AEAD: ciphertext with the tag appended."""
    return _call('aead_seal', alg, params, key, nonce, aad, plaintext)[0]


def decrypt(alg, key, nonce, ciphertext, aad=b'', params=None):
    """AEAD: the plaintext; raises NextsslError (code 14) when the tag does not verify."""
    return _call('aead_open', alg, params, key, nonce, aad, ciphertext)[0]


def kem_keygen(alg, params=None):
    """(public key, private key)."""
    return _call('kem_keygen', alg, params)


def kem_encaps(alg, pk, params=None):
    """(ciphertext, shared secret)."""
    return _call('kem_encaps', alg, params, pk)


def kem_decaps(alg, sk, ct, params=None):
    """The shared secret."""
    return _call('kem_decaps', alg, params, sk, ct)[0]


def sign_keygen(alg, params=None):
    """(public key, private key)."""
    return _call('sign_keygen', alg, params)


def sign(alg, sk, msg, ctx=b'', params=None):
    """Detached signature of `msg`."""
    return _call('sign_detached', alg, params, sk, msg, ctx)[0]


def verify(alg, pk, msg, sig, ctx=b'', params=None):
    """True when `sig` is a valid signature of `msg` under `pk`."""
    return _check('verify_detached', alg, params, pk, msg, ctx, sig)


class Signer:
    """A private key prepared once for many signatures (nextssl_signer_*). Use it as a context manager or call
    close(); the prepared key is zeroized when it is released."""

    def __init__(self, alg, sk, params=None):
        self._h = _call('signer_new', alg, params, sk)[0]

    def sign(self, msg, ctx=b''):
        return _call('signer_sign', self._h, msg, ctx)[0]

    def close(self):
        if self._h:
            h, self._h = self._h, 0
            _call('signer_free', h)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:  # noqa: BLE001 (interpreter shutdown)
            pass


__all__ = ['default_algorithm', 'hash_label', 'hash_label_verify', 'random', 'mac', 'encrypt', 'decrypt', 'kem_keygen', 'kem_encaps', 'kem_decaps',
           'sign_keygen', 'sign', 'verify', 'Signer']
