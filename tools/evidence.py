#!/usr/bin/env python3
"""Generate docs/evidence.json: what has been shown about each algorithm, from test results only (never typed per row).

Inputs:
  docs/algo.generated.json          every algorithm (id, dir, tier)
  algos/<dir>/kat/*                 published test vectors (count and source, as tools/readme_algos.py classifies them)
  crates/nextssl-registry/tests/kat.rs
                                    the smoke test's lists of algorithms whose upstream itself is incomplete
  --smoke FILE                      ids that passed the smoke test (crates/nextssl-registry/tests/kat.rs: key and size
                                    checks, round trip, tamper rejection) in the latest full run, one per line;
                                    without it the previous docs/evidence.json results are kept

Evidence (one per algorithm):
  kat              published test vectors are replayed by a test (registry or the crate's own) and the smoke test passes
  self-tested      no published vectors are replayed (none exist, or only vectors made by us); the smoke test passes
  upstream-limited the upstream code is incomplete (see `limit`); kept as published, the smoke test checks the rest
  pending          the full check was not run (`not_run` says why); sizes and rejected input are checked

`tier` is not evidence: it decides API access (safe/standard: safe API; others: root API only) and records the
security status (broken, legacy, research). Pages show both separately.
Usage: python tools/evidence.py [--smoke FILE] [--check]"""
import json
import os
import re
import sys

from readme_algos import kat_replayed, kat_source

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "evidence.json")
KAT_RS = os.path.join(ROOT, "crates", "nextssl-registry", "tests", "kat.rs")
# kat.rs list -> the reason shown for upstream-limited algorithms
LIMITS = {
    "DATASET_OPTIONAL": "encryption needs a precomputed dataset; the upstream generator is included, the dataset is not shipped",
    "UPSTREAM_NO_DECRYPT": "the published decryption is incomplete and never authenticates",
    "UPSTREAM_NO_VERIFY": "the published verification rejects the scheme's own signatures",
    "UPSTREAM_NEVER_ENDS": "the published key generation never ends (its hash overruns its own key buffer); only sizes and rejected input are checked",
}
# kat.rs list -> why the full check (key generation, use, tamper rejection) of a pending algorithm was not run
NOT_RUN = {
    "SMOKE_TOO_SLOW": "key generation takes longer than a CI job may",
    "DEEP": "key generation takes longer than a CI job may",
    "HUGE_MEMORY": "signing needs more than 13 GB of memory",
}
LABEL = {"kat": "KAT verified", "self-tested": "self-tested", "upstream-limited": "upstream limited", "pending": "pending"}


def api(tier):
    return "safe API" if tier in ("safe", "standard") else "root API only"


def limits(lists=LIMITS):
    src = open(KAT_RS, encoding="utf-8").read()
    out = {}
    for name, why in lists.items():
        m = re.search(r"const %s: &\[&str\] =\s*&\[(.*?)\];" % name, src, re.S)
        if not m:
            sys.exit("kat.rs has no list %s" % name)
        for i in re.findall(r'"([^"]+)"', m.group(1)):
            out[i] = why
    return out


def build(smoke):
    gen = json.load(open(os.path.join(ROOT, "docs", "algo.generated.json"), encoding="utf-8"))["algorithms"]
    lim, slow = limits(), limits(NOT_RUN)
    res = {}
    for a in gen:
        i = a["id"]
        src = kat_source(os.path.join(ROOT, "algos", a["dir"]))
        passed = i in smoke
        if i in lim:
            ev = "upstream-limited" if passed else "pending"
        elif not passed:
            ev = "pending"
        else:
            # kat only when a test replays the vectors; vectors that no test reads prove nothing
            ev = "kat" if src not in ("no KAT yet", "own reference vectors") and kat_replayed(os.path.join(ROOT, "algos", a["dir"]), a["kind"]) else "self-tested"
        e = {"evidence": ev, "vectors": src, "api": api(a.get("tier", "")), "tier": a.get("tier", "")}
        if i in lim:
            e["limit"] = lim[i]
        if ev == "pending" and i in slow:
            e["not_run"] = slow[i]
        res[i] = e
    return res


def main():
    args = sys.argv[1:]
    prev = json.load(open(OUT, encoding="utf-8"))["algorithms"] if os.path.exists(OUT) else {}
    if "--smoke" in args:
        f = args[args.index("--smoke") + 1]
        smoke = {x.strip() for x in open(f, encoding="utf-8") if x.strip()}
    else:
        smoke = {i for i, e in prev.items() if e["evidence"] in ("kat", "self-tested", "upstream-limited")}
    res = build(smoke)
    counts = {}
    for e in res.values():
        counts[e["evidence"]] = counts.get(e["evidence"], 0) + 1
    doc = {"generated_by": "tools/evidence.py", "counts": dict(sorted(counts.items())), "algorithms": dict(sorted(res.items()))}
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    if "--check" in args:
        same = os.path.exists(OUT) and open(OUT, encoding="utf-8").read() == text
        print("docs/evidence.json up to date" if same else "docs/evidence.json stale")
        sys.exit(0 if same else 1)
    open(OUT, "w", encoding="utf-8", newline="\n").write(text)
    print(len(res), "algorithms", dict(sorted(counts.items())))


if __name__ == "__main__":
    main()
