"""Differential test data for the hybrid KEMs (x25519-mlkem768, secp384r1-mlkem1024) against OpenSSL 3.5's libcrypto.

    python tools/hybrid_kem_openssl.py --libcrypto PATH --id ID --ours OURS.json --encaps-cmd "CMD" --work DIR

Writes algos/kem/hybrid-kem/<id>/kat/openssl.json with two parts, both replayed by the crate's `openssl_vectors` test:
  vectors          encapsulations made by OpenSSL (EVP_PKEY_encapsulate on the X25519MLKEM768 / SecP384r1MLKEM1024
                   KEM), to OpenSSL's own key pairs ("keys": "openssl", where OpenSSL can export the private key)
                   and to our public keys ("keys": "ours", imported raw); our decapsulation must give its secret.
  ours_to_openssl  our encapsulations to OpenSSL's key pairs: OpenSSL generates key pairs (kept in this process),
                   CMD (the crate's ignored `encaps_to_given` test) encapsulates to their public keys, and OpenSSL
                   decapsulates with its own private keys; the secret it gets is stored, and our test checks that
                   our encapsulation reproduces the ciphertext and that secret. (No private key crosses over:
                   OpenSSL 3.5.6 can neither export nor import a SecP*MLKEM private key, see param().)
OpenSSL's raw "pub"/"priv" encodings are the draft's concatenations, the same as ours.
"""
import argparse, ctypes as C, json, os, shlex, subprocess, sys

NAMES = {'x25519-mlkem768': 'X25519MLKEM768', 'secp384r1-mlkem1024': 'SecP384r1MLKEM1024'}
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--libcrypto', required=True)
    ap.add_argument('--id', required=True, choices=sorted(NAMES))
    ap.add_argument('--ours', required=True)
    ap.add_argument('--encaps-cmd', required=True, help='runs encaps_to_given (env NEXTSSL_HYBRID_PKS/_ENCAPS_OUT)')
    ap.add_argument('--work', required=True, help='scratch directory for the exchange files')
    ap.add_argument('-n', type=int, default=8)
    a = ap.parse_args()
    L = C.CDLL(a.libcrypto)
    vp, sz, P = C.c_void_p, C.c_size_t, C.POINTER
    for f, res, args in [
        ('OpenSSL_version', C.c_char_p, [C.c_int]),
        ('EVP_PKEY_CTX_new_from_name', vp, [vp, C.c_char_p, C.c_char_p]),
        ('EVP_PKEY_CTX_new_from_pkey', vp, [vp, vp, C.c_char_p]),
        ('EVP_PKEY_CTX_free', None, [vp]),
        ('EVP_PKEY_free', None, [vp]),
        ('EVP_PKEY_keygen_init', C.c_int, [vp]),
        ('EVP_PKEY_generate', C.c_int, [vp, P(vp)]),
        ('EVP_PKEY_get_octet_string_param', C.c_int, [vp, C.c_char_p, C.c_char_p, sz, P(sz)]),
        ('EVP_PKEY_encapsulate_init', C.c_int, [vp, vp]),
        ('EVP_PKEY_encapsulate', C.c_int, [vp, C.c_char_p, P(sz), C.c_char_p, P(sz)]),
        ('EVP_PKEY_decapsulate_init', C.c_int, [vp, vp]),
        ('EVP_PKEY_decapsulate', C.c_int, [vp, C.c_char_p, P(sz), C.c_char_p, sz]),
        ('EVP_PKEY_new_raw_private_key_ex', vp, [vp, C.c_char_p, C.c_char_p, C.c_char_p, sz]),
        ('EVP_PKEY_new_raw_public_key_ex', vp, [vp, C.c_char_p, C.c_char_p, C.c_char_p, sz]),
    ]:
        fn = getattr(L, f)
        fn.restype, fn.argtypes = res, args
    ver = L.OpenSSL_version(0).decode()
    name = NAMES[a.id].encode()

    def ok(rc, what):
        if rc != 1:
            sys.exit(f'{what} failed')

    def param(pkey, key):
        """An octet-string key parameter, or None when OpenSSL cannot export it (3.5.6 exports no SecP*MLKEM
        private key: mlx_kmgmt.c reads the EC scalar as an octet string, EC exports it as a BIGNUM)."""
        n = sz(0)
        ok(L.EVP_PKEY_get_octet_string_param(pkey, key, None, 0, C.byref(n)), f'size of {key}')
        buf = C.create_string_buffer(n.value)
        if L.EVP_PKEY_get_octet_string_param(pkey, key, buf, n.value, C.byref(n)) != 1:
            return None
        return buf.raw[:n.value]

    def encaps(pkey):
        e = L.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        ok(L.EVP_PKEY_encapsulate_init(e, None), 'encapsulate_init')
        nct, nss = sz(0), sz(0)
        ok(L.EVP_PKEY_encapsulate(e, None, C.byref(nct), None, C.byref(nss)), 'encapsulate size')
        ct, ss = C.create_string_buffer(nct.value), C.create_string_buffer(nss.value)
        ok(L.EVP_PKEY_encapsulate(e, ct, C.byref(nct), ss, C.byref(nss)), 'encapsulate')
        L.EVP_PKEY_CTX_free(e)
        return ct.raw[:nct.value], ss.raw[:nss.value]

    def decaps(pkey, ct):
        ctx = L.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
        ok(L.EVP_PKEY_decapsulate_init(ctx, None), 'decapsulate_init')
        n = sz(0)
        ok(L.EVP_PKEY_decapsulate(ctx, None, C.byref(n), ct, len(ct)), 'decapsulate size')
        ss = C.create_string_buffer(n.value)
        ok(L.EVP_PKEY_decapsulate(ctx, ss, C.byref(n), ct, len(ct)), 'decapsulate')
        L.EVP_PKEY_CTX_free(ctx)
        return ss.raw[:n.value]

    vec = []
    # 1a. OpenSSL's own key pairs (where OpenSSL can export the private key)
    for _ in range(a.n):
        g = L.EVP_PKEY_CTX_new_from_name(None, name, None)
        ok(L.EVP_PKEY_keygen_init(g), 'keygen_init')
        pkey = vp()
        ok(L.EVP_PKEY_generate(g, C.byref(pkey)), 'generate')
        L.EVP_PKEY_CTX_free(g)
        pk, sk = param(pkey, b'encoded-pub-key'), param(pkey, b'priv')
        if sk is None:
            L.EVP_PKEY_free(pkey)
            print('OpenSSL cannot export this private key: using our key pairs for its encapsulations')
            break
        ct, ss = encaps(pkey)
        assert decaps(pkey, ct) == ss, 'OpenSSL does not decapsulate its own ciphertext'
        L.EVP_PKEY_free(pkey)
        vec.append({'keys': 'openssl', 'pk_hex': pk.hex(), 'sk_hex': sk.hex(), 'ct_hex': ct.hex(), 'ss_hex': ss.hex()})
    # 1b. OpenSSL encapsulates to our public keys (imported raw); our decapsulation must give its secret
    for r in json.load(open(a.ours, encoding='utf-8')):
        pk = bytes.fromhex(r['pk_hex'])
        pkey = L.EVP_PKEY_new_raw_public_key_ex(None, name, None, pk, len(pk))
        if not pkey:
            sys.exit('OpenSSL refused our public key')
        ct, ss = encaps(pkey)
        L.EVP_PKEY_free(pkey)
        vec.append({'keys': 'ours', 'pk_hex': r['pk_hex'], 'sk_hex': r['sk_hex'], 'ct_hex': ct.hex(), 'ss_hex': ss.hex()})

    # 2. our encapsulations to OpenSSL's key pairs, decapsulated by OpenSSL
    keys = []
    for _ in range(a.n):
        g = L.EVP_PKEY_CTX_new_from_name(None, name, None)
        ok(L.EVP_PKEY_keygen_init(g), 'keygen_init')
        pkey = vp()
        ok(L.EVP_PKEY_generate(g, C.byref(pkey)), 'generate')
        L.EVP_PKEY_CTX_free(g)
        keys.append((pkey, param(pkey, b'encoded-pub-key')))
    pks_path, enc_path = os.path.join(a.work, f'pks-{a.id}.json'), os.path.join(a.work, f'enc-{a.id}.json')
    with open(pks_path, 'w', encoding='utf-8') as f:
        json.dump([pk.hex() for _, pk in keys], f)
    if os.path.exists(enc_path):
        os.remove(enc_path)
    env = dict(os.environ, NEXTSSL_HYBRID_PKS=pks_path, NEXTSSL_HYBRID_ENCAPS_OUT=enc_path)
    r = subprocess.run(shlex.split(a.encaps_cmd, posix=False), env=env, capture_output=True, text=True)
    if r.returncode != 0 or not os.path.exists(enc_path):
        sys.exit(f'encaps command failed:\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}')
    ours = []
    for (pkey, pk), e in zip(keys, json.load(open(enc_path, encoding='utf-8'))):
        assert e['pk_hex'] == pk.hex()
        oss = decaps(pkey, bytes.fromhex(e['ct_hex']))
        L.EVP_PKEY_free(pkey)
        if oss.hex() != e['ss_hex']:
            sys.exit(f'MISMATCH: OpenSSL decapsulated another secret than ours (pk {pk.hex()[:16]}...)')
        ours.append({'pk_hex': e['pk_hex'], 'coins_hex': e['coins_hex'], 'ct_hex': e['ct_hex'],
                     'openssl_ss_hex': oss.hex()})
    if len(ours) != a.n:
        sys.exit(f'{len(ours)} encapsulations back, {a.n} expected')

    out = os.path.join(ROOT, 'algos', 'kem', 'hybrid-kem', a.id, 'kat', 'openssl.json')
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        json.dump({'algorithm': a.id,
                   'source': f'differential against {ver} libcrypto, KEM {NAMES[a.id]} (draft-ietf-tls-ecdhe-mlkem), '
                             'made by tools/hybrid_kem_openssl.py: "vectors" are OpenSSL encapsulations (to its own '
                             'and to our key pairs), decapsulated by us; "ours_to_openssl" are our encapsulations to '
                             'OpenSSL key pairs, decapsulated by OpenSSL',
                   'vectors': vec, 'ours_to_openssl': ours}, f, indent=1)
        f.write('\n')
    print(f'{out}: {len(vec)} OpenSSL encapsulations ({sum(v["keys"] == "openssl" for v in vec)} to its own keys), {len(ours)} of ours decapsulated by OpenSSL ({ver})')


if __name__ == '__main__':
    main()
