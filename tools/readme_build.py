#!/usr/bin/env python3
"""Write README.md and docs/PLANNED.md.

README.md        docs/readme_head.md (hand-written; {library}, {planned}, {total} are filled in), one badge per family
                 of the library, and the planned algorithms by name.
docs/PLANNED.md  every planned algorithm: permanent number, id, name, status, code and specification links.

The library comes from docs/algo.generated.json and docs/evidence.json, the planned algorithms from
registry/planned.toml with their numbers in docs/algo-index.json: files of this repository only, so that the result is
the same on every machine. It replaces the main() of tools/readme_algos.py, which read a list outside the repository;
the functions there are still used, and changing that file would invalidate stored CI results (tools/layer_cache.py).

    python3 tools/readme_build.py           write them
    python3 tools/readme_build.py --check   exit 1 if one of them is stale (guard)
"""
import collections
import json
import os
import sys
import tomllib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from algo_links import anchor  # noqa: E402
from readme_algos import ORDER, badge, kat_source  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAMES = {
    "abe": "Attribute-based encryption", "aead": "Authenticated encryption", "auth": "Authentication protocols",
    "block": "Block ciphers", "checksum": "Checksums", "commit": "Commitments and accumulators", "curve": "Curves",
    "drbg": "DRBG", "encoding": "Encodings", "fhe": "Homomorphic encryption and PIR",
    "fpe": "Format-preserving encryption", "h2c": "Hash to curve", "hash": "Hash functions",
    "ibe": "Identity-based encryption", "kdf": "Key derivation", "kem": "Key encapsulation (KEM)", "kex": "Key exchange",
    "keywrap": "Key wrapping", "mac": "MAC", "mode": "Block cipher modes", "oprf": "OPRF", "ot": "Oblivious transfer",
    "other": "Other", "pake": "PAKE", "permutation": "Permutations", "pke": "Public-key encryption", "prng": "PRNG",
    "pwhash": "Password hashing", "rng": "RNG", "sign": "Digital signatures", "sss": "Secret sharing",
    "stream": "Stream ciphers", "threshold": "Threshold cryptography", "vrf": "VRF", "wideblock": "Wide-block ciphers",
    "xof": "XOF", "zk": "Zero knowledge"}
EVIDENCE = [("🟢", "kat", "KAT verified", "published test vectors replayed, all checks pass"),
            ("🔷", "self-tested", "self-tested", "no published vectors replayed; round trip, tamper and size checks pass"),
            ("🟠", "upstream-limited", "upstream limited", "the published code itself is incomplete (kept as published)"),
            ("⚪", "pending", "pending", "in the library, checks not passing yet")]
TIERS = ("safe", "standard", "legacy", "broken", "research", "unverified")
KIND = {"code-exists": "code exists", "spec-only": "specification only", "unknown": "no public code found yet"}


def load(name):
    with open(os.path.join(ROOT, *name.split("/")), encoding="utf-8") as f:
        return json.load(f)


def by_size(groups):
    return sorted(groups, key=lambda c: (-len(groups[c]), c))


def cell(text):
    return " ".join(str(text).split()).replace("|", "\\|").replace("<", "&lt;")


def link(text, url):
    if str(url).startswith(("https://", "http://")):
        return "[%s](<%s>)" % (text, url)
    return cell(url) if url else ""


def library():
    """Rows by category: (category, id, evidence, KAT source, tier, page, family)."""
    ev = load("docs/evidence.json")["algorithms"]
    groups = collections.defaultdict(list)
    for a in load("docs/algo.generated.json")["algorithms"]:
        st = ev[a["id"]]["evidence"] if a["id"] in ev else "pending"
        groups[a["category"]].append((a["category"], a["id"], st, kat_source(os.path.join(ROOT, "algos", a["dir"])),
                                      a.get("tier", ""), "docs/algorithms/%s.md#%s" % (a["category"], anchor(a["id"])),
                                      a["family"]))
    return groups


def planned():
    number = load("docs/algo-index.json").get("planned") or {}
    with open(os.path.join(ROOT, "registry", "planned.toml"), "rb") as f:
        rows = tomllib.load(f)
    missing = sorted(set(rows) - set(number))
    if missing:
        sys.exit("readme_build: no number for %s (run tools/algo_index.py)" % ", ".join(missing))
    groups = collections.defaultdict(list)
    for i, a in rows.items():
        groups[a["category"]].append(dict(a, id=i, number="%06x" % number[i]))
    unknown = sorted(set(groups) - set(NAMES))
    if unknown:
        sys.exit("readme_build: category without a title: " + ", ".join(unknown))
    for c in groups:
        groups[c].sort(key=lambda a: a["id"])
    return groups


def readme(lib, plan):
    n_lib, n_plan = (sum(map(len, g.values())) for g in (lib, plan))
    cnt = collections.Counter(r[2] for rows in lib.values() for r in rows)
    tier = collections.Counter(r[4] for rows in lib.values() for r in rows)
    copyleft = sum(bool(a.get("copyleft")) for a in load("docs/algo.generated.json")["algorithms"])
    with open(os.path.join(ROOT, "docs", "readme_head.md"), encoding="utf-8") as f:
        out = [f.read().rstrip()]
    for key, n in (("{library}", n_lib), ("{planned}", n_plan), ("{total}", n_lib + n_plan)):
        out[0] = out[0].replace(key, str(n))
    out += ["", "<!-- ALGOS:BEGIN (generated by tools/readme_build.py; do not edit by hand) -->", "",
            "| | Algorithms | Where |", "|---|---:|---|",
            "| **In the library**, usable now | **%d** | [docs/algorithms](docs/algorithms/README.md), "
            "[registry/algo.txt](registry/algo.txt) |" % n_lib,
            "| **Planned**, not usable yet | **%d** | [docs/PLANNED.md](docs/PLANNED.md), "
            "[registry/planned.toml](registry/planned.toml) |" % n_plan,
            "| Together | **%d** | [docs/algo-index.json](docs/algo-index.json): one permanent number each |" % (n_lib + n_plan),
            "", "### In the library <sub>%d</sub>" % n_lib, "",
            " · ".join("%s %s **%d**" % (m, t, cnt[k]) for m, k, t, _ in EVIDENCE), "",
            "<sub>" + " · ".join("%s %s: %s" % (m, t, x) for m, _, t, x in EVIDENCE) + ". ⚠ = tier broken (kept for "
            "completeness and interoperability, not for new security use).</sub>", "",
            "Tiers: " + " · ".join("`%s` %d" % (t, tier[t]) for t in TIERS) + ". Only `safe` and `standard` are on the "
            "default API; `unverified` means that the source was found and the checks above pass where shown, but nobody "
            "independent has reviewed it. %d algorithms are GPL/LGPL and only in the `copyleft` archives." % copyleft, "",
            "One badge per family: the message counts its variants by evidence, the colour is the least proven one. "
            "Click a badge for source, documentation and reference links.", ""]
    for cat in by_size(lib):
        fams = collections.defaultdict(list)
        for r in sorted(lib[cat], key=lambda r: (ORDER[r[2]], r[1].lower())):
            fams[r[6]].append(r)
        src = collections.Counter(r[3] for r in lib[cat])
        out += ["#### %s <sub>%d</sub>" % (NAMES.get(cat, cat), len(lib[cat])),
                "<sub>" + " · ".join("%s %d" % x for x in src.most_common()) + "</sub>", "",
                " ".join(badge(f, fams[f]) for f in sorted(fams, key=lambda f: (min(ORDER[r[2]] for r in fams[f]), f.lower()))), ""]
    out += ["### Planned <sub>%d</sub>" % n_plan, "",
            "**Not in the library yet and not callable.** Each one already has its permanent number and keeps it when it "
            "is imported. Number, status, code and specification of each: [docs/PLANNED.md](docs/PLANNED.md).", ""]
    for cat in by_size(plan):
        out += ["<details><summary><b>%s</b> %d</summary>" % (NAMES[cat], len(plan[cat])), "",
                " · ".join("[%s](docs/PLANNED.md#%s)" % (a["id"], cat) for a in plan[cat]), "", "</details>"]
    return "\n".join(out + ["", "<!-- ALGOS:END -->"]) + "\n"


def planned_page(plan):
    rows = [a for c in plan.values() for a in c]
    kinds = collections.Counter(a["kind"] for a in rows)
    out = ["# Planned algorithms", "",
           "<!-- generated by tools/readme_build.py from registry/planned.toml; do not edit by hand -->", "",
           "**%d algorithms that are not in the library yet.** " % len(rows)
           + " · ".join("%s %d" % (KIND[k], n) for k, n in kinds.most_common()) + ".", "",
           "To change or add one, edit [registry/planned.toml](../registry/planned.toml), then run "
           "`python tools/algo_index.py`, `python tools/registry_files.py` and `python tools/readme_build.py`. An imported "
           "algorithm gets its own `algo.toml` under `algos/` and its row here is removed; the number stays.", "",
           " · ".join("[%s](#%s) %d" % (NAMES[c], c, len(plan[c])) for c in by_size(plan)), ""]
    for cat in by_size(plan):
        out += ['<a id="%s"></a>' % cat, "", "## %s (%d)" % (NAMES[cat], len(plan[cat])), "",
                "| Number | Id | Name | Status | Code | Specification | Why not yet |", "|---|---|---|---|---|---|---|"]
        for a in plan[cat]:
            why = a["reason"] + ("; " + a["notes"] if a.get("notes") else "")
            out.append("| `%s` | `%s` | %s | %s | %s | %s | %s |" % (
                a["number"], a["id"], cell(a["name"]), a.get("status", "not classified"),
                link("source", a.get("source")) or KIND[a["kind"]], link("link", a.get("spec")), cell(why)))
        out.append("")
    return "\n".join(out)


def main():
    lib, plan = library(), planned()
    stale = []
    for name, text in (("README.md", readme(lib, plan)), ("docs/PLANNED.md", planned_page(plan))):
        p = os.path.join(ROOT, *name.split("/"))
        old = open(p, encoding="utf-8").read() if os.path.exists(p) else None
        if old != text:
            stale.append(name)
            if "--check" not in sys.argv:
                with open(p, "w", encoding="utf-8", newline="\n") as f:
                    f.write(text)
    if "--check" in sys.argv and stale:
        sys.exit("readme_build: stale %s (run python3 tools/readme_build.py)" % ", ".join(stale))
    print("readme_build: %d in the library, %d planned%s" % (
        sum(map(len, lib.values())), sum(map(len, plan.values())), " (current)" if not stale else ", written"))


if __name__ == "__main__":
    main()
