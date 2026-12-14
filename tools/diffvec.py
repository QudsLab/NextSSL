#!/usr/bin/env python3
"""Differential test against stable reference libraries.

  gen OUTDIR [--n N] [--only id,id]   random inputs, outputs computed by the reference library,
                                      one JSON per algorithm (format: kat.rs
                                      differential_vectors_from_reference_libraries)
  check OURSDIR                       our outputs (NEXTSSL_DIFF_OUT) checked by the reference library
  list                                which profile ids have a reference here and which do not

References: OpenSSL (PyCA cryptography), libsodium (PyNaCl), PyCryptodome, argon2-cffi, Python's
hashlib/hmac/base64 (OpenSSL underneath). Inputs are fresh os.urandom on every run, so each run
tests different values; a failing file is kept for replay.

Flow (Windows host or Linux, no Docker needed):
  python tools/diffvec.py gen D:/Dev/nextssl-cache/tmp/diff/ref
  NEXTSSL_DIFF_DIR=.../ref NEXTSSL_DIFF_OUT=.../ours cargo test -p nextssl-registry \
      --features copyleft,all-heavy --test kat differential_vectors_from_reference_libraries
  python tools/diffvec.py check D:/Dev/nextssl-cache/tmp/diff/ours
"""
import base64, hashlib, hmac, json, os, subprocess, sys, tomllib
from pathlib import Path

from cryptography.hazmat.primitives import cmac, hashes, keywrap, poly1305, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, mlkem, x448, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.decrepit.ciphers import modes as old_modes  # CFB, CFB8, OFB moved here
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, AESGCMSIV, AESSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from cryptography.hazmat.backends.openssl import backend as _ossl
import nacl.bindings as sodium
from Crypto.Cipher import AES as PcdAES, ChaCha20 as PcdChaCha20
from Crypto.Hash import KMAC128, KMAC256, cSHAKE128, cSHAKE256
import argon2
from argon2 import low_level as argon2_ll

ROOT = Path(__file__).resolve().parent.parent
R = os.urandom
LENS = [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1000, 4097]
HASHES = {"sha224": hashes.SHA224, "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512,
          "sha512-224": hashes.SHA512_224, "sha512-256": hashes.SHA512_256, "sha3-224": hashes.SHA3_224,
          "sha3-256": hashes.SHA3_256, "sha3-384": hashes.SHA3_384, "sha3-512": hashes.SHA3_512}
HASHLIB = {"sha224": "sha224", "sha256": "sha256", "sha384": "sha384", "sha512": "sha512",
           "sha512-224": "sha512_224", "sha512-256": "sha512_256", "sha3-224": "sha3_224",
           "sha3-256": "sha3_256", "sha3-384": "sha3_384", "sha3-512": "sha3_512"}


def h(b):
    return b.hex()


def enc(c, data):
    e = c.encryptor()
    return e.update(data) + e.finalize()


# ---------------------------------------------------------------- per-kind generators
def g_hash(i):
    def f(n):
        out = []
        for k in range(n):
            m = R(LENS[k % len(LENS)])
            if i in HASHLIB:
                d = hashlib.new(HASHLIB[i], m).digest()
            elif i == "blake2b-512":
                d = hashlib.blake2b(m, digest_size=64).digest()
            elif i == "blake2s":
                d = hashlib.blake2s(m, digest_size=32).digest()
            elif i == "sm3":
                x = hashes.Hash(hashes.SM3()); x.update(m); d = x.finalize()
            out.append({"op": "hash", "msg_hex": h(m), "out_hex": h(d)})
        return out
    return f


def g_xof(i):
    def f(n):
        out = []
        for k in range(n):
            m, L = R(LENS[k % len(LENS)]), [1, 16, 32, 64, 136, 168, 200, 1000][k % 8]
            if i == "shake128":
                d = hashlib.shake_128(m).digest(L); v = {}
            elif i == "shake256":
                d = hashlib.shake_256(m).digest(L); v = {}
            else:
                cust = R(k % 20)
                d = (cSHAKE128 if i == "cshake128" else cSHAKE256).new(data=m, custom=cust).read(L)
                v = {"params": {"custom_hex": h(cust)}} if cust else {}
            out.append({"msg_hex": h(m), "out_hex": h(d), **v})
        return out
    return f


def g_mac(i):
    def f(n):
        out = []
        for k in range(n):
            m = R(LENS[k % len(LENS)])
            p = {}
            if i.startswith("hmac"):
                hn = {"hmac": ["sha256", "sha384", "sha512", "sha224", "sha512-224", "sha512-256", "sha3-224",
                               "sha3-256", "sha3-384", "sha3-512"][k % 10]}.get(i, i[5:])
                if i == "hmac":
                    p = {"hash": hn}
                key = R([1, 16, 32, 64, 65, 128, 200][k % 7])
                t = hmac.new(key, m, HASHLIB[hn]).digest()
            elif i == "aes-cmac":
                key = R([16, 24, 32][k % 3]); c = cmac.CMAC(algorithms.AES(key)); c.update(m); t = c.finalize()
            elif i == "aes-cmac-prf-128":  # RFC 4615: a key that is not 16 bytes is first CMAC'd under zero
                key = R([16, 1, 10, 20, 32][k % 5])
                kk = key
                if len(key) != 16:
                    c = cmac.CMAC(algorithms.AES(bytes(16))); c.update(key); kk = c.finalize()
                c = cmac.CMAC(algorithms.AES(kk)); c.update(m); t = c.finalize()
            elif i == "poly1305":
                key = R(32); t = poly1305.Poly1305.generate_tag(key, m)
            elif i == "blake2b-mac":
                key = R([1, 16, 32, 64][k % 4]); t = hashlib.blake2b(m, key=key, digest_size=64).digest()
            elif i == "blake2s-mac":
                key = R([1, 16, 32][k % 3]); t = hashlib.blake2s(m, key=key, digest_size=32).digest()
            elif i in ("kmac128", "kmac256"):
                key = R([32, 48, 64][k % 3]); cust = R(k % 12); L = [16, 32, 64][k % 3]  # PyCryptodome wants >= 32 for KMAC256
                t = (KMAC128 if i == "kmac128" else KMAC256).new(key=key, data=m, mac_len=L, custom=cust).digest()
                if cust:
                    p = {"custom_hex": h(cust)}
            v = {"key_hex": h(key), "msg_hex": h(m), "tag_hex": h(t)}
            if p:
                v["params"] = p
            out.append(v)
        return out
    return f


def g_kdf(i):
    def f(n):
        out = []
        for k in range(n):
            hn = ["sha256", "sha384", "sha512", "sha224", "sha512-224", "sha512-256", "sha3-224", "sha3-256",
                  "sha3-384", "sha3-512"][k % 10] if i != "hkdf-sha256" else "sha256"
            H = HASHES[hn]
            ikm, salt, info, L = R(1 + k * 7 % 80), R(k * 5 % 40), R(k * 3 % 30), [1, 16, 32, 42, 64, 100][k % 6]
            p = {"hash": hn}
            if i in ("hkdf", "hkdf-sha256"):
                d = HKDF(H(), L, salt or None, info).derive(ikm)
            elif i == "hkdf-extract":
                info = b""; L = H.digest_size
                d = hmac.new(salt or bytes(H.digest_size), ikm, HASHLIB[hn]).digest()
            elif i == "hkdf-expand":
                salt = b""; ikm = R(max(H.digest_size, 28) + k % 10)
                d = HKDFExpand(H(), L, info).derive(ikm)
            elif i == "x963-kdf":
                salt = b""; d = X963KDF(H(), L, info).derive(ikm)
            elif i == "concat-kdf":
                if hn in ("sha512-224", "sha512-256"):
                    p = {"hash": "sha256"}; H = hashes.SHA256
                salt = b""; d = ConcatKDFHash(H(), L, info).derive(ikm)
            v = {"key_hex": h(ikm), "salt_hex": h(salt), "info_hex": h(info), "out_hex": h(d)}
            if i != "hkdf-sha256":
                v["params"] = p
            out.append(v)
        return out
    return f


def g_pw(i):
    def f(n):
        out = []
        for k in range(min(n, 6)):
            pw, salt = R(k * 9 % 40), R(16 + k % 3)
            if i.startswith("argon2"):
                t = {"argon2id": argon2.Type.ID, "argon2i": argon2.Type.I, "argon2d": argon2.Type.D}[i]
                m_kib, tc, par, L = [64, 256, 1024][k % 3], 1 + k % 3, 1 + k % 2, [16, 32, 64][k % 3]
                prm = {"m_kib": m_kib, "t": tc, "p": par}
                raw = argon2_ll.hash_secret_raw(pw, salt, tc, m_kib, par, L, t)
                phc = argon2.PasswordHasher(time_cost=tc, memory_cost=m_kib, parallelism=par, hash_len=L,
                                            salt_len=16, type=t).hash(pw, salt=salt)
                out.append({"op": "pw_verify", "password_hex": h(pw), "salt_hex": h(salt), "phc": phc,
                            "params": prm})
                out.append({"op": "pw_derive", "password_hex": h(pw), "salt_hex": h(salt), "out_hex": h(raw),
                            "params": prm})
            elif i == "scrypt":
                ln, r, par, L = [4, 8, 10][k % 3], [1, 8][k % 2], 1, [16, 32, 64][k % 3]
                raw = hashlib.scrypt(pw, salt=salt, n=1 << ln, r=r, p=par, dklen=L, maxmem=1 << 26)
                out.append({"op": "pw_derive", "password_hex": h(pw), "salt_hex": h(salt), "out_hex": h(raw),
                            "params": {"ln": ln, "r": r, "p": par}})
            else:  # pbkdf2*
                hn = {"pbkdf2-hmac-sha256": "sha256", "pbkdf2-hmac-sha512": "sha512"}.get(
                    i, ["sha256", "sha384", "sha512", "sha224", "sha3-256", "sha3-512"][k % 6])
                it, L = [1, 2, 1000][k % 3], [16, 32, 64][k % 3]
                raw = hashlib.pbkdf2_hmac(HASHLIB[hn], pw, salt, it, L)
                prm = {"iterations": it}
                if i == "pbkdf2":
                    prm["hash"] = hn
                out.append({"op": "pw_derive", "password_hex": h(pw), "salt_hex": h(salt), "out_hex": h(raw),
                            "params": prm})
        return out
    return f


def g_block(i):
    def f(n):
        out = []
        for _ in range(n):
            ksz = {"aes-128": 16, "aes-192": 24, "aes-256": 32, "sm4": 16}[i]
            key, pt = R(ksz), R(16)
            alg = algorithms.SM4(key) if i == "sm4" else algorithms.AES(key)
            out.append({"key_hex": h(key), "pt_hex": h(pt), "ct_hex": h(enc(Cipher(alg, modes.ECB()), pt))})
        return out
    return f


def ksz(i):
    return {"128": 16, "192": 24, "256": 32}[i.split("-")[1]]


def g_mode(i):
    def f(n):
        out = []
        for k in range(n):
            if i.endswith("-cbc") or i.endswith("-cfb") or i.endswith("-cfb8"):
                key, iv = R(ksz(i)), R(16)
                pt = R(16 * (k % 6)) if i.endswith("-cbc") else R(LENS[k % len(LENS)])
                m = modes.CBC(iv) if i.endswith("-cbc") else old_modes.CFB(iv) if i.endswith("-cfb") else old_modes.CFB8(iv)
                ct = enc(Cipher(algorithms.AES(key), m), pt)
                out.append({"key_hex": h(key), "nonce_hex": h(iv), "pt_hex": h(pt), "ct_hex": h(ct)})
            elif i.endswith("-xts"):
                key, tw = R(2 * ksz(i)), R(16)
                while key[: len(key) // 2] == key[len(key) // 2:]:
                    key = R(len(key))
                pt = R(16 + k * 7 % 100)
                out.append({"key_hex": h(key), "nonce_hex": h(tw), "pt_hex": h(pt),
                            "ct_hex": h(enc(Cipher(algorithms.AES(key), modes.XTS(tw)), pt))})
            elif i in ("aes-kw", "aes-kwp"):
                kek = R([16, 24, 32][k % 3])
                if i == "aes-kw":
                    pt = R(16 + 8 * (k % 5)); ct = keywrap.aes_key_wrap(kek, pt)
                else:
                    pt = R(1 + k * 5 % 60); ct = keywrap.aes_key_wrap_with_padding(kek, pt)
                out.append({"key_hex": h(kek), "nonce_hex": "", "pt_hex": h(pt), "ct_hex": h(ct)})
        return out
    return f


def g_stream(i):
    def f(n):
        out = []
        for k in range(n):
            d = R(LENS[k % len(LENS)])
            if i.endswith("-ctr") or i.endswith("-ofb"):
                key, iv = R(ksz(i)), R(16)
                if i.endswith("-ctr") and k % 4 == 0:  # counter block near 2^128 wrap
                    iv = b"\xff" * 15 + bytes([0xFE])
                m = modes.CTR(iv) if i.endswith("-ctr") else old_modes.OFB(iv)
                o = enc(Cipher(algorithms.AES(key), m), d)
                out.append({"key_hex": h(key), "nonce_hex": h(iv), "data_hex": h(d), "out_hex": h(o)})
            elif i == "chacha20":
                key, nonce = R(32), R(12)
                o = enc(Cipher(algorithms.ChaCha20(key, bytes(4) + nonce), None), d)
                out.append({"key_hex": h(key), "nonce_hex": h(nonce), "data_hex": h(d), "out_hex": h(o)})
            elif i == "xchacha20":
                key, nonce = R(32), R(24)
                o = PcdChaCha20.new(key=key, nonce=nonce).encrypt(d)
                out.append({"key_hex": h(key), "nonce_hex": h(nonce), "data_hex": h(d), "out_hex": h(o)})
        return out
    return f


def g_aead(i):
    def f(n):
        out = []
        for k in range(n):
            pt, aad = R(LENS[k % len(LENS)]), R([0, 1, 13, 16, 64][k % 5])
            if i.endswith("-gcm"):
                key, nonce = R(ksz(i)), R(12); ct = AESGCM(key).encrypt(nonce, pt, aad)
            elif "-ccm" in i:
                key, nonce = R(ksz(i)), R(12)
                ct = AESCCM(key, tag_length=8 if i.endswith("-8") else 16).encrypt(nonce, pt, aad)
            elif i.endswith("-gcm-siv"):
                key, nonce = R(ksz(i)), R(12); ct = AESGCMSIV(key).encrypt(nonce, pt, aad)
            elif i.startswith("aes-siv-cmac"):
                key, nonce = R(32 if i.endswith("256") else 64), b""
                aad = aad or R(3)  # one associated-data component, as RFC 5297 / Wycheproof
                ct = AESSIV(key).encrypt(pt, [aad])
                ct = ct  # SIV || C
            elif i.endswith("-eax"):
                key, nonce = R(ksz(i)), R(16)
                c = PcdAES.new(key, PcdAES.MODE_EAX, nonce=nonce, mac_len=16); c.update(aad)
                e, t = c.encrypt_and_digest(pt); ct = e + t
            elif i == "chacha20-poly1305":
                key, nonce = R(32), R(12); ct = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
            elif i == "xchacha20-poly1305":
                key, nonce = R(32), R(24)
                ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(pt, aad, nonce, key)
            elif i == "aegis128l":
                key, nonce = R(16), R(16); ct = sodium.crypto_aead_aegis128l_encrypt(pt, aad, nonce, key)
            elif i == "aegis256":
                key, nonce = R(32), R(32); ct = sodium.crypto_aead_aegis256_encrypt(pt, aad, nonce, key)
            v = {"key_hex": h(key), "nonce_hex": h(nonce), "aad_hex": h(aad), "pt_hex": h(pt), "ct_hex": h(ct)}
            if i.startswith("aegis"):  # libsodium's AEGIS tag is 256-bit, ours 128-bit: compare the ciphertext
                v.update(op="aead_ct", ct_hex=h(ct[: len(pt)]))
            out.append(v)
        return out
    return f


CURVES = {"p256": ec.SECP256R1, "p384": ec.SECP384R1, "p521": ec.SECP521R1, "secp256k1": ec.SECP256K1}
ECH = {"p256": hashes.SHA256, "p384": hashes.SHA384, "p521": hashes.SHA512, "secp256k1": hashes.SHA256}


def ec_raw_sk(sk, size):
    return sk.private_numbers().private_value.to_bytes(size, "big")


def ec_pk(pk):
    return pk.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def g_kex(i):
    def f(n):
        out = []
        for _ in range(n):
            if i in ("x25519", "x448"):
                M = x25519.X25519PrivateKey if i == "x25519" else x448.X448PrivateKey
                a, b = M.generate(), M.generate()
                ss = a.exchange(b.public_key())
                sk = a.private_bytes_raw(); peer = b.public_key().public_bytes_raw()
            else:
                c = CURVES[i.split("-")[1]]
                a, b = ec.generate_private_key(c()), ec.generate_private_key(c())
                size = (a.curve.key_size + 7) // 8
                ss = a.exchange(ec.ECDH(), b.public_key()); sk = ec_raw_sk(a, size); peer = ec_pk(b.public_key())
            out.append({"sk_hex": h(sk), "peer_pk_hex": h(peer), "ss_hex": h(ss)})
        return out
    return f


MLDSA = {"ml-dsa-44": mldsa.MLDSA44PrivateKey, "ml-dsa-65": mldsa.MLDSA65PrivateKey,
         "ml-dsa-87": mldsa.MLDSA87PrivateKey}
# PyCA exposes the sizes OpenSSL's default provider offers; ML-KEM-512 is missing in cryptography 50
MLKEM = {k: getattr(mlkem, c) for k, c in (("ml-kem-512", "MLKEM512PrivateKey"), ("ml-kem-768", "MLKEM768PrivateKey"),
                                           ("ml-kem-1024", "MLKEM1024PrivateKey")) if hasattr(mlkem, c)}


def g_sign(i):
    def f(n):
        out = []
        for k in range(n):
            msg = R(LENS[k % len(LENS)])
            if i in ("ed25519", "ed448"):
                M = ed25519.Ed25519PrivateKey if i == "ed25519" else ed448.Ed448PrivateKey
                seed = R(32 if i == "ed25519" else 57)
                sk = M.from_private_bytes(seed)
                out.append({"op": "sign_seed", "seed_hex": h(seed), "pk_hex": h(sk.public_key().public_bytes_raw()),
                            "msg_hex": h(msg), "sig_hex": h(sk.sign(msg)), "deterministic": True})
            elif i in MLDSA:
                seed, ctx = R(32), R(k % 4 * 20)
                sk = MLDSA[i].from_seed_bytes(seed)
                out.append({"op": "sign_seed", "seed_hex": h(seed), "pk_hex": h(sk.public_key().public_bytes_raw()),
                            "msg_hex": h(msg), "ctx_hex": h(ctx), "sig_hex": h(sk.sign(msg, ctx or None))})
            else:  # ecdsa: the reference signs, we verify (r||s); we sign from a seed, the reference verifies
                cn = i.split("-", 1)[1]
                sk = ec.generate_private_key(CURVES[cn]())
                size = (sk.curve.key_size + 7) // 8
                der = sk.sign(msg, ec.ECDSA(ECH[cn]()))
                r, s = decode_dss_signature(der)
                out.append({"pk_hex": h(ec_pk(sk.public_key())), "msg_hex": h(msg),
                            "sig_hex": h(r.to_bytes(size, "big") + s.to_bytes(size, "big"))})
                if k < 4:
                    seed = ec_raw_sk(ec.generate_private_key(CURVES[cn]()), size)  # a valid scalar (< n)
                    out.append({"op": "sign_seed", "seed_hex": h(seed), "msg_hex": h(msg)})  # ours -> reference
        return out
    return f


def g_kem(i):
    def f(n):
        out = []
        for _ in range(n):
            seed = R(64)
            sk = MLKEM[i].from_seed_bytes(seed)
            ss, ct = sk.public_key().encapsulate()
            out.append({"op": "kem_seed", "seed_hex": h(seed), "pk_hex": h(sk.public_key().public_bytes_raw()),
                        "ct_hex": h(ct), "ss_hex": h(ss)})
        return out
    return f


def g_enc(i):
    def f(n):
        out = []
        for k in range(n):
            d = R(k * 3 % 70)
            t = {"base16": base64.b16encode, "base32": base64.b32encode, "base32hex": base64.b32hexencode,
                 "base64": base64.b64encode, "base64url": base64.urlsafe_b64encode}[i](d)
            out.append({"data_hex": h(d), "text_hex": h(t)})
        return out
    return f


def generator(i, kind):
    if kind == "hash" and (i in HASHLIB or i in ("blake2b-512", "blake2s", "sm3")):
        return g_hash(i)
    if kind == "xof" and i in ("shake128", "shake256", "cshake128", "cshake256"):
        return g_xof(i)
    if kind == "mac" and (i.startswith("hmac") or i in ("aes-cmac", "aes-cmac-prf-128", "poly1305", "blake2b-mac",
                                                         "blake2s-mac", "kmac128", "kmac256")):
        return g_mac(i)
    if kind == "kdf" and i in ("hkdf", "hkdf-sha256", "hkdf-extract", "hkdf-expand", "x963-kdf", "concat-kdf"):
        return g_kdf(i)
    if kind == "pwhash" and (i.startswith("argon2") or i == "scrypt" or i.startswith("pbkdf2")):
        return g_pw(i)
    if kind == "blockcipher":
        return g_block(i)
    if kind == "blockmode" and not i.startswith("aes-128-cbc-cs") and i != "aes-fpe-ff1":
        return g_mode(i)
    if kind == "streamcipher":
        return g_stream(i)
    if kind == "aead" and i != "ascon-aead128":
        return g_aead(i)
    if kind == "kex":
        return g_kex(i)
    if kind == "sign" and not i.startswith("slh-dsa"):
        return g_sign(i)
    if kind == "kem" and i in MLKEM:
        return g_kem(i)
    if kind == "encoding":
        return g_enc(i)
    return None


def profile_algos():
    ids = subprocess.run([sys.executable, str(ROOT / "tools/profile_check.py"), "--list"], capture_output=True,
                         text=True, check=True).stdout.split()
    kinds = {}
    for t in (ROOT / "algos").rglob("algo.toml"):
        d = tomllib.loads(t.read_text(encoding="utf-8"))
        if d.get("id") in ids:
            kinds[d["id"]] = d.get("kind")
    return sorted(set(ids)), kinds


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"
    ids, kinds = profile_algos()
    if cmd == "list":
        no = [i for i in ids if generator(i, kinds.get(i)) is None]
        print(f"reference available: {len(ids) - len(no)} of {len(ids)} profile ids")
        print("no reference here:", " ".join(no))
        return 0
    if cmd == "gen":
        out = Path(sys.argv[2]); out.mkdir(parents=True, exist_ok=True)
        n = int(sys.argv[sys.argv.index("--n") + 1]) if "--n" in sys.argv else 24
        only = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else None
        total = 0
        for i in ids:
            if only and i not in only:
                continue
            g = generator(i, kinds.get(i))
            if g is None:
                continue
            vs = g(n)
            for k, v in enumerate(vs):
                v["id"] = f"diff-{k}"
            ref = f"{_ossl.openssl_version_text()}, libsodium {sodium.sodium_version_string() if hasattr(sodium, 'sodium_version_string') else ''}, pycryptodome, argon2-cffi"
            (out / f"{i}.json").write_text(json.dumps({"algorithm": i, "reference": ref, "vectors": vs}))
            total += len(vs)
        print(f"wrote {total} vectors for {len(list(out.glob('*.json')))} algorithms into {out}")
        return 0
    if cmd == "check":
        return check(Path(sys.argv[2]))
    print(__doc__)
    return 2


def check(d):
    bad = ran = 0
    for f in sorted(d.glob("*.json")):
        doc = json.loads(f.read_text())
        i = doc["algorithm"]
        for v in doc["vectors"]:
            ran += 1
            try:
                if v["op"] == "sign":
                    pk, msg, sig = (bytes.fromhex(v[k]) for k in ("pk_hex", "msg_hex", "sig_hex"))
                    ctx = bytes.fromhex(v.get("ctx_hex", ""))
                    if i == "ed25519":
                        ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
                    elif i == "ed448":
                        ed448.Ed448PublicKey.from_public_bytes(pk).verify(sig, msg)
                    elif i in MLDSA:
                        cls = {"ml-dsa-44": mldsa.MLDSA44PublicKey, "ml-dsa-65": mldsa.MLDSA65PublicKey,
                               "ml-dsa-87": mldsa.MLDSA87PublicKey}[i]
                        cls.from_public_bytes(pk).verify(sig, msg, ctx or None)
                    else:
                        cn = i.split("-", 1)[1]
                        size = len(sig) // 2
                        der = encode_dss_signature(int.from_bytes(sig[:size], "big"), int.from_bytes(sig[size:], "big"))
                        ec.EllipticCurvePublicKey.from_encoded_point(CURVES[cn](), pk).verify(
                            der, msg, ec.ECDSA(ECH[cn]()))
                elif v["op"] == "kem":
                    sk = MLKEM[i].from_seed_bytes(bytes.fromhex(v["seed_hex"]))
                    if sk.decapsulate(bytes.fromhex(v["ct_hex"])) != bytes.fromhex(v["ss_hex"]):
                        raise ValueError("reference decapsulation gives a different shared secret")
                elif v["op"] == "phc":
                    phc = v["phc"]
                    if not argon2.PasswordHasher().verify(phc, bytes.fromhex(v["password_hex"])):
                        raise ValueError("reference rejects our PHC string")
                else:
                    raise ValueError(f"unknown op {v['op']}")
            except Exception as e:  # noqa: BLE001 - report every failure, keep going
                bad += 1
                print(f"CHECK FAIL {i} / {v.get('id')}: {type(e).__name__}: {e}")
    print(f"reference check of our outputs: {ran} vectors, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
