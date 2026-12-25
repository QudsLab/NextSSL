#!/usr/bin/env python3
"""Write README.md and docs/PLANNED.md.

README.md        docs/readme_head.md (hand-written; {library}, {planned}, {total} are filled in), one badge per family
                 of the library, and the planned algorithms by name.
                 The sizes come from docs/release_sizes.json (tools/release_sizes.py, after each release).
docs/PLANNED.md  every planned algorithm: permanent number, id, name, status, code and specification links.

The library comes from docs/algo.generated.json and docs/evidence.json, the planned algorithms from
registry/planned.toml with their numbers in docs/algo-index.json: files of this repository only, so that the result is
the same on every machine.

    python3 tools/readme_build.py           write them
    python3 tools/readme_build.py --check   exit 1 if one of them is stale (guard)
"""
import collections
import json
import os
import re
import sys
import tomllib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from algo_links import anchor  # noqa: E402
import install_data  # noqa: E402
import speed_chart  # noqa: E402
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
            ("⚪", "pending", "pending", "in the library, the full check was not run yet (it needs hours or more memory than a CI machine has)")]
# Vector sources made independently of the implementation they test (docs/evidence.json `vectors`).
INDEPENDENT = ("NIST ACVP/CAVP vectors", "standard's test vectors", "RFC test vectors", "Wycheproof")
TIERS = ("safe", "standard", "legacy", "broken", "research", "candidate")
KIND = {"code-exists": "code exists", "composition": "built from algorithms already in the library", "spec-only": "specification only", "unknown": "no public code found yet"}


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


def size(n):
    """Decimal units, as the registries and GitHub's API count them."""
    for unit, f in (("GB", 1e9), ("MB", 1e6), ("kB", 1e3)):
        if n >= f:
            return "%s %s" % (("%.0f" if n >= 10 * f else "%.1f") % (n / f), unit)
    return "%d B" % n


def release_files(d):
    """The table of the release archives, from docs/release_sizes.json (tools/release_sizes.py)."""
    icon = ('<img src="https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/%s.svg" width="28" height="28" '
            'alt="%s" />')
    apple = ('<picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.simpleicons.org/apple/white" />'
             + icon % ("apple/apple-original", "macOS") + "</picture>")
    linux, windows = icon % ("linux/linux-original", "Linux"), icon % ("windows11/windows11-original", "Windows")
    wasm = icon % ("wasm/wasm-original", "WebAssembly")
    rows = [(linux, "Linux x64", "linux-x64"), (linux, "Linux arm64", "linux-arm64"), (windows, "Windows x64", "windows-x64"),
            (windows, "Windows arm64", "windows-arm64"), (apple, "macOS arm64", "macos-arm64"),
            (wasm, "WebAssembly, one module", "wasm"), (wasm, "WebAssembly, one module per algorithm", "wasm-algos")]
    base = "https://github.com/QudsLab/NextSSL/releases/download/v%s/" % d["version"]

    def cell_for(name):
        return install_data.badge("download", size(d["archives"][name]), "257de0", base + name) if name in d["archives"] else "-"
    out = ["Version %s. Each archive has the library, `nextssl.h` (not for WebAssembly) and the licenses; the native ones also "
           "the static library, which is most of the size. The GPL/LGPL algorithms are only in the `copyleft` archives. "
           "" % d["version"], "", install_data.badge("checksums", "SHA256SUMS", "6e7681", base + "SHA256SUMS"), "",
           "| | Platform | Download | Library alone, unpacked | With GPL/LGPL algorithms |", "|:---:|---|---:|---:|---:|"]
    for pic, title, key in rows:
        name = "nextssl-%s-%s.tar.gz" % (d["version"], key)
        lib = d["library"].get(name)
        pic = '<a href="%s%s">%s</a>' % (base, name, pic)
        out.append("| %s | **%s** | %s | %s | %s |" % (pic, title, cell_for(name), size(lib) if lib else "-",
                                                       cell_for(name.replace(".tar.gz", "-copyleft.tar.gz"))))
    out += product_files(d, rows[:5])
    return "\n".join(out)


def product_files(d, rows):
    """The release archives of CommonSSL and TinySSL, and the total size of the three releases."""
    prod = load("docs/product_sizes.json")
    ver, names = prod["version"], (("commonssl", "CommonSSL"), ("tinyssl", "TinySSL"))
    base = "https://github.com/QudsLab/NextSSL/releases/"
    out = ["", "**CommonSSL and TinySSL**, version %s: shared and static library, `nextssl.h` and the licenses." % ver, "",
           "| | Platform | CommonSSL | TinySSL |", "|:---:|---|---:|---:|"]
    for pic, title, key in rows:
        cells = []
        for p, _ in names:
            name = "%s-%s-%s.tar.gz" % (p, ver, key)
            cells.append(install_data.badge("download", size(prod[p]["archives"][name]), "257de0",
                                            "%sdownload/%s-v%s/%s" % (base, p, ver, name)))
        out.append("| %s | **%s** | %s |" % (pic, title, " | ".join(cells)))
    total = [("NextSSL", "v" + d["version"], d["total"])] + [(t, "%s-v%s" % (p, ver), prod[p]["total"]) for p, t in names]
    return out + ["", "All files of a release together: " + ", ".join(
        "[%s %s](%stag/%s) %s in %d files" % (t, tag.split("v")[-1], base, tag, size(n), files)
        for t, tag, (files, n) in total) + "."]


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


def profile_counts():
    """{name}, {name_core}, {name_compat}, {name_strict} of every profile, for the README and docs/PROFILES.md."""
    out = {}
    for name in ("commonssl", "tinyssl"):
        with open(os.path.join(ROOT, "profiles", name + ".toml"), "rb") as f:
            p = tomllib.load(f)
        core, compat = (sum(map(len, p.get(k, {}).values())) for k in ("core", "compat"))
        out.update({name: core + compat, name + "_core": core, name + "_compat": compat,
                    name + "_strict": core - len(p.get("levels", {}).get("not_strict", []))})
    return out


def profiles_page(n_lib):
    """docs/PROFILES.md with its count table written between the markers."""
    n = profile_counts()
    with open(os.path.join(ROOT, "docs", "PROFILES.md"), encoding="utf-8") as f:
        text = f.read()
    rows = ["| Library | Algorithms | core | of which strict | compat |", "|---|---:|---:|---:|---:|"]
    rows += ["| **%s** | **%d** | %d | %d | %d |" % (t, n[k], n[k + "_core"], n[k + "_strict"], n[k + "_compat"])
             for t, k in (("CommonSSL", "commonssl"), ("TinySSL", "tinyssl"))]
    rows += ["| **NextSSL** | **%d** | | | |" % n_lib]
    text, k = re.subn(r"(<!-- COUNTS:BEGIN [^\n]*-->\n).*?(<!-- COUNTS:END -->)",
                      lambda m: m.group(1) + "\n".join(rows) + "\n" + m.group(2), text, flags=re.S)
    if k != 1:
        sys.exit("readme_build: docs/PROFILES.md has no COUNTS markers")
    return text


def readme(lib, plan):
    n_lib, n_plan = (sum(map(len, g.values())) for g in (lib, plan))
    cnt = collections.Counter(r[2] for rows in lib.values() for r in rows)
    tier = collections.Counter(r[4] for rows in lib.values() for r in rows)
    copyleft = sum(bool(a.get("copyleft")) for a in load("docs/algo.generated.json")["algorithms"])
    indep = sum(1 for v in load("docs/evidence.json")["algorithms"].values()
                if v.get("evidence") == "kat" and v.get("vectors") in INDEPENDENT)
    with open(os.path.join(ROOT, "docs", "readme_head.md"), encoding="utf-8") as f:
        out = [f.read().rstrip()]
    sizes = load("docs/release_sizes.json")
    sizes["packages"]["luarocks"] = sizes["archives"]["nextssl-lua-%s.tar.gz" % sizes["version"]]
    for key, n in sizes["packages"].items():
        out[0] = out[0].replace("{size:%s}" % key, size(n))
    out[0] = out[0].replace("{files}", release_files(sizes)).replace("{library_main}", str(n_lib - copyleft))
    out[0] = out[0].replace("{binaries}", install_data.binary_table(size)).replace("{packages}", install_data.package_table(size))
    for key, n in profile_counts().items():
        out[0] = out[0].replace("{%s}" % key, str(n))
    bench = load("docs/bench.json")
    out[0] = out[0].replace("{speed}", speed_chart.images(bench)).replace("{bench_machine}", bench["machine"])
    out[0] = out[0].replace("{speed_summary}", speed_chart.summary(bench)[0])
    if "{size:" in out[0]:
        sys.exit("readme_build: a {size:...} in docs/readme_head.md has no number in docs/release_sizes.json")
    for key, n in (("{library}", n_lib), ("{planned}", n_plan), ("{total}", n_lib + n_plan),
                   ("{kat}", cnt["kat"]), ("{independent}", indep)):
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
            "default API; `candidate` means that the source was found and the checks above pass where shown, but nobody "
            "independent has reviewed it. %d algorithms are GPL/LGPL and only in the `copyleft` archives." % copyleft, "",
            "Of the %d KAT-verified algorithms, %d are checked against vectors made independently of the code "
            "(NIST ACVP/CAVP, the standard, an RFC, Wycheproof); the others replay the authors' or SUPERCOP's "
            "published vectors." % (cnt["kat"], indep), "",
            "Every family with its variants, evidence and links: **[docs/ALGORITHMS.md](docs/ALGORITHMS.md)**.", ""]
    page = ["# Algorithms", "", "<!-- generated by tools/readme_build.py; do not edit by hand -->", "",
            "%d in the library, %d planned. " % (n_lib, n_plan) +
            " · ".join("%s %s **%d**" % (m, t, cnt[k]) for m, k, t, _ in EVIDENCE), "",
            "<sub>" + " · ".join("%s %s: %s" % (m, t, x) for m, _, t, x in EVIDENCE) + ". ⚠ = tier broken.</sub>", "",
            "One badge per family: the message counts its variants by evidence, the colour is the least proven one. "
            "Click a badge for source, documentation and reference links.", ""]
    main_part, out = out, page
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
    return ("\n".join(main_part + ["<!-- ALGOS:END -->"]) + "\n",
            "\n".join(out).replace("](docs/", "](").replace("](registry/", "](../registry/") + "\n")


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


def bench_page():
    b = load("docs/bench.json")
    return "\n".join(["# NextSSL vs OpenSSL", "",
                      "<!-- generated by tools/readme_build.py from docs/bench.json (tools/bench/run.py); do not edit by hand -->",
                      "", "Machine: %s. %s" % (b["machine"], b["method"]), "",
                      install_data.speed_table([r for r in b["rows"] if r.get("openssl")]), ""])


def why_page():
    b = load("docs/bench.json")
    with open(os.path.join(ROOT, "docs", "why_faster_head.md"), encoding="utf-8") as f:
        text = f.read()
    line, slow = speed_chart.summary(b)
    table = "\n".join(["| Algorithm | NextSSL / OpenSSL |", "|---|---|"]
                      + ["| %s | %s |" % (i, ", ".join(v)) for i, v in slow.items()])
    best = speed_chart.routed(b)

    def num(m):
        i, op = m.group(1).split("/")
        if (i, op) not in best:
            sys.exit("readme_build: docs/why_faster_head.md names %s/%s, which docs/bench.json has not" % (i, op))
        return "%.2f×" % best[(i, op)]["ratio"]
    text = re.sub(r"\{r:([^}]+)\}", num, text)
    return (text.replace("{charts}", speed_chart.images(b, "../")).replace("{summary}", line).replace("{slower}", table)
            .replace("{bench_machine}", b["machine"]))


def main():
    lib, plan = library(), planned()
    stale = []
    head, algos = readme(lib, plan)
    files = [("README.md", head), ("docs/ALGORITHMS.md", algos), ("docs/PLANNED.md", planned_page(plan)), ("docs/bench.md", bench_page()),
             ("docs/WHY_FASTER.md", why_page()), ("docs/PROFILES.md", profiles_page(sum(map(len, lib.values()))))]
    files += sorted(speed_chart.files(load("docs/bench.json")).items())
    files += sorted(install_data.pages(load("docs/release_sizes.json")["version"]).items())
    for name, text in files:
        p = os.path.join(ROOT, *name.split("/"))
        old = open(p, encoding="utf-8").read() if os.path.exists(p) else None
        if old != text:
            stale.append(name)
            if "--check" not in sys.argv:
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8", newline="\n") as f:
                    f.write(text)
    if "--check" in sys.argv and stale:
        sys.exit("readme_build: stale %s (run python3 tools/readme_build.py)" % ", ".join(stale))
    print("readme_build: %d in the library, %d planned%s" % (
        sum(map(len, lib.values())), sum(map(len, plan.values())), " (current)" if not stale else ", written"))


if __name__ == "__main__":
    main()
