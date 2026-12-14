#!/usr/bin/env python3
"""Replay SUPERCOP's own test (try.c + try-anything.c, verbatim) for every NextSSL algorithm taken from SUPERCOP, through
the NextSSL C ABI, and compare the printed checksum with the primitive's published `checksumsmall`.

    python3 tools/supercop_try.py --lib DIR [--only id,id] [--jobs N] [--out FILE]
    python3 tools/supercop_try.py --ref --only id,id     (SUPERCOP's ref code from the crate, no library)

DIR holds libnextssl_ffi.so and include/nextssl.h (a release archive, unpacked). Linux only. Each algorithm is built in
its own directory under $RUNNER_TEMP (or /tmp) and run with a time limit. --out writes the ids whose checksum matched,
one per line. With --expect FILE (tools/supercop/passed.txt, read by tools/evidence.py) only the ids in FILE decide the exit
status: each must still match. Without it, exit status 1 when any algorithm fails or mismatches.
"""
import argparse
import concurrent.futures
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SC = ROOT / "tools" / "supercop"
OPS = ("crypto_aead", "crypto_hash", "crypto_stream", "crypto_auth")
TIME_LIMIT = 300
CFLAGS = []

PROTOS = {
    "crypto_aead": """int crypto_aead_encrypt(unsigned char *,unsigned long long *,const unsigned char *,unsigned long long,
 const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *,const unsigned char *);
int crypto_aead_decrypt(unsigned char *,unsigned long long *,unsigned char *,const unsigned char *,unsigned long long,
 const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);""",
    "crypto_hash": "int crypto_hash(unsigned char *,const unsigned char *,unsigned long long);",
    "crypto_stream": """int crypto_stream(unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);
int crypto_stream_xor(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *,const unsigned char *);""",
    "crypto_auth": """int crypto_auth(unsigned char *,const unsigned char *,unsigned long long,const unsigned char *);
int crypto_auth_verify(const unsigned char *,const unsigned char *,unsigned long long,const unsigned char *);""",
}
DEFAULTS = {"crypto_aead": {"NSECBYTES": 0, "NOOVERLAP": 0}}

# Stand-ins for SUPERCOP's support headers: timing and the kernel RNG are not part of the checksum.
STUBS = {
    "kernelrandombytes.h": "#include <stdlib.h>\nstatic void kernelrandombytes(unsigned char *x,unsigned long long n)"
                           "{ while (n--) *x++ = (unsigned char) rand(); }\n",
    "cpucycles.h": "#include <time.h>\nstatic long long cpucycles(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t);"
                   " return t.tv_sec*1000000000LL+t.tv_nsec; }\nstatic long long cpucycles_persecond(void){ return 1000000000LL; }\n",
    "crypto_uint8.h": "#include <stdint.h>\ntypedef uint8_t crypto_uint8;\n",
    "crypto_uint32.h": "#include <stdint.h>\ntypedef uint32_t crypto_uint32;\n",
    "crypto_uint64.h": "#include <stdint.h>\ntypedef uint64_t crypto_uint64;\n",
    "crypto_declassify.h": "extern void crypto_declassify(const void *,unsigned long long);\n",
    "stq.h": "static long long stq2_longlong(long long *x,long long n){ return n ? x[0] : 0; }\n",
    "crypto_uint16.h": "#include <stdint.h>\ntypedef uint16_t crypto_uint16;\n",
    "crypto_int8.h": "#include <stdint.h>\ntypedef int8_t crypto_int8;\n",
    "crypto_int16.h": "#include <stdint.h>\ntypedef int16_t crypto_int16;\n",
    "crypto_int32.h": "#include <stdint.h>\ntypedef int32_t crypto_int32;\n",
    "crypto_int64.h": "#include <stdint.h>\ntypedef int64_t crypto_int64;\n",
    "crypto_verify_16.h": "static int crypto_verify_16(const unsigned char *x,const unsigned char *y)"
                          "{ unsigned d = 0; int i; for (i = 0;i < 16;++i) d |= x[i] ^ y[i]; return d ? -1 : 0; }\n",
    "crypto_verify_32.h": "static int crypto_verify_32(const unsigned char *x,const unsigned char *y)"
                          "{ unsigned d = 0; int i; for (i = 0;i < 32;++i) d |= x[i] ^ y[i]; return d ? -1 : 0; }\n",
    "randombytes.h": "",
    "test-loops.inc": "",
    "test-more.inc": "",
}


NAMES = ("KEYBYTES", "NSECBYTES", "NPUBBYTES", "ABYTES", "NOOVERLAP", "BYTES", "NONCEBYTES")


def header(op, api, from_api_h=False):
    lines = ["#ifndef CRYPTO_OP_H", "#define CRYPTO_OP_H"]
    if from_api_h:
        # SUPERCOP's own way: the implementation's api.h gives the sizes.
        lines.append('#include "api.h"')
        for k in NAMES:
            lines += ["#ifdef CRYPTO_%s" % k, "#define %s_%s CRYPTO_%s" % (op, k, k), "#endif"]
        for k, v in DEFAULTS.get(op, {}).items():
            lines += ["#ifndef %s_%s" % (op, k), "#define %s_%s %d" % (op, k, v), "#endif"]
    else:
        defs = dict(DEFAULTS.get(op, {}))
        defs.update(api)
        lines += ["#define %s_%s %d" % (op, k, v) for k, v in sorted(defs.items())]
    lines += ['#define %s_IMPLEMENTATION "nextssl"' % op, '#define %s_VERSION "-"' % op,
              "#ifdef __cplusplus", 'extern "C" {', "#endif", PROTOS[op], "#ifdef __cplusplus", "}", "#endif", "#endif", ""]
    return "\n".join(lines)


def crate_ref(alg):
    """The upstream directory the crate builds (first `upstream/...` entry of INCLUDES in build.rs), holding api.h."""
    for toml in ROOT.glob("algos/*/*/%s/algo.toml" % alg):
        build = (toml.parent / "build.rs").read_text(encoding="utf-8", errors="replace")
        for rel in re.findall(r'"(upstream/[^"]+)"', build.split("const INCLUDES", 1)[-1].split(";", 1)[0]):
            if (toml.parent / rel / "api.h").is_file():
                return toml.parent / rel
        for api in sorted(toml.parent.glob("upstream/**/api.h"), key=lambda p: (p.parent.name != "ref", len(str(p)))):
            return api.parent
    return None


def one(alg, spec, lib, base, ref=False, src=None, tag=None):
    op = spec["op"]
    d = base / (tag or alg)
    d.mkdir(parents=True)
    for name, text in STUBS.items():
        (d / name).write_text(text)
    (d / "crypto_op.h").write_text(header(op, spec["api"], ref))
    (d / (op + ".h")).write_text('#include "crypto_op.h"\n')
    exe = d / "try"
    inc = ["-I", str(d), "-I", str(SC / "harness" / "include")]
    harness = [str(SC / "harness" / op / "try.c"), str(SC / "harness" / "try-anything.c")]
    if ref:
        # SUPERCOP's own ref code instead of the library: shows whether the published checksum comes from it.
        src = src or crate_ref(alg)
        if src is None:
            return tag or alg, "build", "no upstream api.h"
        objs = []
        for n, f in enumerate(harness + sorted(map(str, src.glob("*.c"))) + sorted(map(str, src.glob("*.cpp")))):
            o = str(d / ("%d.o" % n))
            tool = "c++" if f.endswith(".cpp") else "cc"
            r = subprocess.run([tool, "-O1", "-w", "-DSMALL", "-c", f, "-o", o] + CFLAGS + inc + ["-I", str(src)],
                               capture_output=True, text=True)
            if r.returncode:
                    return tag or alg, "build", " ".join(r.stderr.split())[:400]
            objs.append(o)
        cc = ["c++", "-o", str(exe)] + objs + CFLAGS
    else:
        cc = ["cc", "-O1", "-w", "-DSMALL", "-DOP_" + op, '-DNSL_ALG="%s"' % alg] + inc + [
              "-I", str(lib / "include")] + harness + [str(SC / "shim.c"),
              "-L", str(lib / "lib"), "-lnextssl_ffi", "-Wl,-rpath," + str(lib / "lib")] + CFLAGS + ["-o", str(exe)]
    r = subprocess.run(cc, capture_output=True, text=True)
    if r.returncode:
        return tag or alg, "build", r.stderr.strip()[-400:]
    try:
        r = subprocess.run([str(exe)], capture_output=True, text=True, timeout=TIME_LIMIT, cwd=d)
    except subprocess.TimeoutExpired:
        return tag or alg, "timeout", ""
    shutil.rmtree(d, ignore_errors=True)
    if r.returncode:
        text = (r.stdout + r.stderr).strip()
        return tag or alg, "fail", "exit %d: %s" % (r.returncode, text[:2500] if "Sanitizer" in text else text[-400:])
    got = r.stdout.split()[0] if r.stdout.split() else ""
    if got != spec["checksumsmall"]:
        return tag or alg, "mismatch", "got %s want %s" % (got, spec["checksumsmall"])
    return tag or alg, "ok", ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib")
    ap.add_argument("--cflags", default="", help="extra compiler flags, e.g. -fsanitize=address -g")
    ap.add_argument("--src-root", help="a SUPERCOP tree: build every implementation of each primitive (with --ref)")
    ap.add_argument("--ref", action="store_true", help="build SUPERCOP's ref code from the crate instead of the library")
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    ap.add_argument("--out")
    ap.add_argument("--expect", help="file of ids that must match (tools/supercop/passed.txt); only these decide the exit status")
    a = ap.parse_args()
    CFLAGS[:] = a.cflags.split()
    if not a.lib and not a.ref:
        ap.error("--lib or --ref is required")
    lib = pathlib.Path(a.lib).resolve() if a.lib else None
    specs = json.loads((SC / "primitives.json").read_text())
    todo = {k: v for k, v in specs.items() if v["op"] in OPS}
    if a.only:
        want = set(a.only.split(","))
        todo = {k: v for k, v in todo.items() if k in want}
    base = pathlib.Path(tempfile.mkdtemp(prefix="supercop-", dir=os.environ.get("RUNNER_TEMP")))
    res = {}
    jobs = [(k, v, None, None) for k, v in sorted(todo.items())]
    if a.src_root:
        jobs = []
        for k, v in sorted(todo.items()):
            for api in sorted(pathlib.Path(a.src_root, v["op"], v["primitive"]).glob("**/api.h")):
                jobs.append((k, v, api.parent, "%s/%s" % (k, api.parent.relative_to(pathlib.Path(a.src_root, v["op"], v["primitive"])).as_posix())))
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex:
        for alg, st, why in ex.map(lambda j: one(j[0], j[1], lib, base, a.ref, j[2], j[3]), jobs):
            res[alg] = st
            if st != "ok":
                print("%-10s %s: %s" % (st, alg, why), flush=True)
    counts = {}
    for st in res.values():
        counts[st] = counts.get(st, 0) + 1
    print("supercop_try: %d algorithms %s" % (len(res), dict(sorted(counts.items()))))
    if a.out:
        pathlib.Path(a.out).write_text("".join(k + "\n" for k, v in sorted(res.items()) if v == "ok"))
    shutil.rmtree(base, ignore_errors=True)
    if a.expect:
        want = set(pathlib.Path(a.expect).read_text().split())
        lost = sorted(k for k in want if res.get(k) != "ok")
        new = sorted(k for k, v in res.items() if v == "ok" and k not in want)
        for k in lost:
            print("supercop_try: %s matched before (%s) and does not now: %s" % (k, a.expect, res.get(k, "not run")))
        if new:
            print("supercop_try: newly matching, add to %s: %s" % (a.expect, " ".join(new)))
        sys.exit(1 if lost else 0)
    sys.exit(0 if counts.get("ok", 0) == len(res) else 1)


if __name__ == "__main__":
    main()
