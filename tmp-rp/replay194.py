"""Temporary triage: replay registry-marked KAT files through the C ABI, one process per vector, to find a crash."""
import ctypes, json, sys, glob, subprocess, os
class In(ctypes.Structure): _fields_ = [("ptr", ctypes.c_char_p), ("len", ctypes.c_size_t)]
class Out(ctypes.Structure): _fields_ = [("ptr", ctypes.c_void_p), ("cap", ctypes.c_size_t), ("len", ctypes.c_size_t)]
def one(lib_path, path, idx):
    lib = ctypes.CDLL(lib_path); d = json.load(open(path)); v = d["vectors"][idx]; a = d["algorithm"].encode()
    h = lambda k: bytes.fromhex(v.get(k, ""))
    I = lambda b: ctypes.byref(In(b, len(b)))
    buf = ctypes.create_string_buffer(1 << 21); o = Out(ctypes.cast(buf, ctypes.c_void_p), 1 << 21, 0)
    if "ss_hex" in v and "ct_hex" in v: r = lib.nextssl_root_kem_decaps(a, b"", I(h("sk_hex")), I(h("ct_hex")), ctypes.byref(o)); want = h("ss_hex")
    elif "sig_hex" in v: r = lib.nextssl_root_verify_detached(a, b"", I(h("pk_hex")), I(h("msg_hex")), I(b""), I(h("sig_hex"))); want = None
    elif "sk_hex" in v and "ct_hex" in v: r = lib.nextssl_root_pke_decrypt(a, b"", I(h("sk_hex")), I(h("ct_hex")), I(h("label_hex")), ctypes.byref(o)); want = h("msg_hex")
    elif "data_hex" in v and "key_hex" in v: r = lib.nextssl_root_stream_apply(a, b"", I(h("key_hex")), I(h("nonce_hex")), I(h("data_hex")), ctypes.byref(o)); want = h("out_hex")
    elif "data_hex" in v: r = lib.nextssl_root_checksum(a, b"", I(h("data_hex")), ctypes.byref(o)); want = h("out_hex")
    elif "tag_hex" in v: r = lib.nextssl_root_mac(a, b"", I(h("key_hex")), I(h("msg_hex")), ctypes.c_size_t(len(h("tag_hex"))), ctypes.byref(o)); want = h("tag_hex")
    elif "salt_hex" in v or "info_hex" in v: r = lib.nextssl_root_kdf(a, b"", I(h("key_hex")), I(h("salt_hex")), I(h("info_hex")), ctypes.c_size_t(len(h("out_hex"))), ctypes.byref(o)); want = h("out_hex")
    elif "msg_hex" in v: r = lib.nextssl_root_xof(a, b"", I(h("msg_hex")), ctypes.c_size_t(len(h("out_hex"))), ctypes.byref(o)); want = h("out_hex")
    else: print("skip"); return
    print("ok" if r == 0 and (want is None or buf.raw[:o.len] == want) else "bad rc=%d" % r)
if len(sys.argv) == 4: one(sys.argv[1], sys.argv[2], int(sys.argv[3])); sys.exit()
lib_path = sys.argv[1]
only = set(open(sys.argv[2]).read().split()) if len(sys.argv) > 2 else None
for path in sorted(glob.glob("algos/*/*/*/kat/*.json")):
    d = json.load(open(path))
    if d.get("replay") != "registry" or (only and d["algorithm"] not in only): continue
    for i in range(len(d["vectors"])):
        try: p = subprocess.run([sys.executable, __file__, lib_path, path, str(i)], capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired: print("TIMEOUT", d["algorithm"], i, flush=True); continue
        last = p.stdout.strip().splitlines()[-1:] or [""]
        if p.returncode != 0: print("CRASH exit %d %s %d %s" % (p.returncode, d["algorithm"], i, p.stderr.strip()[-200:]), flush=True)
        elif last[0] != "ok": print("BAD", d["algorithm"], i, last[0], flush=True)
print("done")
