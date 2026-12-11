#!/usr/bin/env python3
"""Write docs/algo-index.json: one short line per algorithm with its fixed number and where its code comes from.

The full metadata stays in algo.toml / docs/algo.generated.json; this file is the quick map (for people and AI tools):
  n       fixed number. Assigned once and never changed or reused: a new algorithm gets the next free number,
          a removed one keeps its number under "retired".
  id, cat, family, tier, license
  source  where the upstream code was taken from:
          <git repo>@<commit> | <archive url> (sha256 in algo.toml) | crates.io/<crate>@<version>
Numbers come from the existing file, so it is both the output and the record of the assignment.
Usage: python tools/algo_index.py [--check]"""
import json
import tomllib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GEN = os.path.join(ROOT, "docs", "algo.generated.json")
PLANNED = os.path.join(ROOT, "registry", "planned.toml")
OUT = os.path.join(ROOT, "docs", "algo-index.json")


def source(up):
    if up.get("repo"):
        return "%s@%s" % (up["repo"], up.get("commit", ""))
    if up.get("url"):
        return up["url"]
    if up.get("crate"):
        return "crates.io/%s@%s" % (up["crate"], up.get("version", "").lstrip("=^~ "))
    return ""


def build():
    algos = json.load(open(GEN, encoding="utf-8"))["algorithms"]
    old = json.load(open(OUT, encoding="utf-8")) if os.path.exists(OUT) else {"algorithms": [], "retired": {}}
    num = {a["id"]: a["n"] for a in old["algorithms"]}
    retired = dict(old.get("retired", {}))
    num.update({k: v for k, v in retired.items()})
    num.update(old.get("planned", {}))
    used = set(num.values())
    nxt = max(used, default=0) + 1
    ids = {a["id"] for a in algos}
    for a in sorted(algos, key=lambda a: (a["category"], a["family"], a["id"])):
        if a["id"] not in num:
            num[a["id"]] = nxt
            nxt += 1
    # Planned algorithms (registry/planned.toml) get their permanent number now; an imported one keeps it.
    with open(PLANNED, "rb") as f:
        planned_rows = tomllib.load(f)
    clash = sorted(i for i in planned_rows if i in ids)
    if clash:
        sys.exit("error: in the library and in registry/planned.toml: %s (remove the planned row)" % ", ".join(clash))
    for i in sorted(planned_rows, key=lambda i: (planned_rows[i].get("category", ""), i)):
        if i not in num:
            num[i] = nxt
            nxt += 1
    planned = {i: num[i] for i in planned_rows}
    retired = {k: v for k, v in num.items() if k not in ids and k not in planned_rows}
    rows = []
    for a in sorted(algos, key=lambda a: num[a["id"]]):
        up = a.get("upstream") or {}
        rows.append({"n": num[a["id"]], "id": a["id"], "cat": a["category"], "family": a["family"],
                     "tier": a.get("tier", ""), "license": up.get("license", ""), "source": source(up)})
    lines = ['{', '  "generated_by": "tools/algo_index.py (do not edit by hand; numbers are fixed once given)",',
             '  "count": %d,' % len(rows), '  "next": %d,' % nxt,
             '  "retired": %s,' % json.dumps(dict(sorted(retired.items(), key=lambda x: x[1]))),
             '  "planned": %s,' % json.dumps(dict(sorted(planned.items(), key=lambda x: x[1]))), '  "algorithms": [']
    lines += ["    " + json.dumps(r, ensure_ascii=False) + ("," if i < len(rows) - 1 else "") for i, r in enumerate(rows)]
    lines += ["  ]", "}"]
    return "\n".join(lines) + "\n", len(rows), len(retired)


def main():
    text, n, r = build()
    cur = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
    if "--check" in sys.argv:
        if text != cur:
            sys.exit("docs/algo-index.json is stale: run python tools/algo_index.py")
        print("docs/algo-index.json is current (%d algorithms)" % n)
        return
    open(OUT, "w", encoding="utf-8", newline="\n").write(text)
    print("docs/algo-index.json: %d algorithms, %d retired" % (n, r))


if __name__ == "__main__":
    main()
