#!/usr/bin/env python3
"""Regenerate the algorithm list in README.md (between <!-- ALGOS:BEGIN --> and <!-- ALGOS:END -->).

Universe = every crate in docs/algo.generated.json + crates staged in D:/Dev/kat_work/stage_1129/algos (if present)
+ every still-open row of D:/Dev/kat_work/import/remaining_status.csv (if present). Every label is taken from data:
- status of library rows: the evidence in docs/evidence.json (tools/evidence.py, from test results): KAT verified /
  self-tested / upstream limited / pending; then staged / planned (with reason);
- KAT source: from the crate's kat file + algo.toml text (NIST/ACVP, RFC, Wycheproof, authors' package, none).
Security status (tier broken) is shown as a mark on the name, not as evidence.
GitHub strips HTML colour styles, so colour is shown with coloured status marks.
Usage: python tools/readme_algos.py"""
import csv, glob, json, os, re, subprocess, collections, html

from algo_links import anchor, urls

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGE = r"D:/Dev/kat_work/stage_1129/algos"
REMAIN = r"D:/Dev/kat_work/import/remaining_status.csv"
REPORTS = r"D:/Dev/kat_work/stage_1129/report_b*.csv"

MARK = {
    "kat": "🟢", "self-tested": "🔷", "upstream-limited": "🟠", "pending": "⚪", "staged": "🟣", "planned": "⚫",
}
# Inline tag colours (rendered by the project site; github.com strips style and shows plain <kbd> tags).
STYLE = {
    "kat": "background:#12351f;color:#7ee787;border:1px solid #238636;border-radius:6px;padding:2px 8px",
    "self-tested": "background:#0c2d4a;color:#79c0ff;border:1px solid #1f6feb;border-radius:6px;padding:2px 8px",
    "upstream-limited": "background:#3b2300;color:#ffa657;border:1px solid #bd561d;border-radius:6px;padding:2px 8px",
    "pending": "background:#2a2a2a;color:#c9d1d9;border:1px solid #484f58;border-radius:6px;padding:2px 8px",
    "staged": "background:#271a3d;color:#d2a8ff;border:1px solid #8957e5;border-radius:6px;padding:2px 8px",
    "planned": "background:#161b22;color:#8b949e;border:1px solid #30363d;border-radius:6px;padding:2px 8px",
}
LEGEND = [
    ("🟢", "KAT verified: published test vectors replayed, all checks pass"),
    ("🔷", "self-tested: no published vectors exist; round trip, tamper and size checks pass"),
    ("🟠", "upstream limited: the published code itself is incomplete (kept as published)"),
    ("⚪", "pending: in the library, checks not passing yet"),
    ("🟣", "code staged for import"),
    ("⚫", "planned: source found or being sourced"),
]


def kat_source(d):
    """Classify the KAT provenance of a crate dir from its kat files and algo.toml text."""
    texts = []
    for f in ("algo.toml",):
        p = os.path.join(d, f)
        if os.path.exists(p):
            texts.append(open(p, encoding="utf-8", errors="replace").read())
    kd = os.path.join(d, "kat")
    n_vec = 0
    if os.path.isdir(kd):
        for f in os.listdir(kd):
            p = os.path.join(kd, f)
            if not os.path.isfile(p):
                continue
            t = open(p, encoding="utf-8", errors="replace").read()
            texts.append(t[:4000])
            n_vec += len(re.findall(r'"(?:msg|pt|key|seed|count|input|in|md|ct)"\s*:', t))
    t = " ".join(texts)
    if n_vec == 0 and re.search(r'"vectors"\s*:\s*\[\s*\]', t):
        return "no KAT yet"
    for pat, lab in ((r"ACVP|CAVP|CAVS", "NIST ACVP/CAVP vectors"), (r"\.rsp|PQCkemKAT|PQCsignKAT|NIST|FIPS|SP 800", "NIST KAT"),
                     (r"Wycheproof", "Wycheproof"), (r"\bRFC ?\d+", "RFC test vectors"), (r"ISO/IEC|GOST|STB|GB/T|KS X|DSTU", "standard's test vectors"),
                     (r"eSTREAM|ECRYPT|CAESAR|SUPERCOP|ShortMsgKAT|LongMsgKAT", "competition KAT (authors' package)")):
        if re.search(pat, t):
            return lab
    return "authors' test vectors" if n_vec else "no KAT yet"


ORDER = {"kat": 0, "self-tested": 1, "upstream-limited": 2, "pending": 3, "staged": 4, "planned": 5}
BADGE_COLOR = {"kat": "2ea043", "self-tested": "1f6feb", "upstream-limited": "d18616", "pending": "6e7681",
               "staged": "8957e5", "planned": "30363d"}
SHORT = {"kat": "KAT", "self-tested": "self", "upstream-limited": "limited", "pending": "pending", "staged": "staged",
         "planned": "planned"}


def shield(text):
    """Escape one part of a shields.io static badge path (- and _ are doubled, space is _)."""
    from urllib.parse import quote
    return quote(text.replace("-", "--").replace("_", "__").replace(" ", "_"), safe="")


def badge(family, items):
    """One shields.io badge per family: label = family (⚠ when any variant is tier broken), message = variant count
    per status, colour = the least proven status in the family; links to the first variant's reference page."""
    sts = collections.Counter(r[2] for r in items)
    worst = max(sts, key=lambda s: ORDER[s])
    msg = " · ".join("%s %d" % (SHORT[s], n) for s, n in sorted(sts.items(), key=lambda x: ORDER[x[0]]))
    if len(items) == 1:
        msg = SHORT[worst]
    label = family + (" ⚠" if any(r[4] == "broken" for r in items) else "")
    img = "![%s](https://img.shields.io/badge/%s-%s-%s)" % (html.escape(label), shield(label), shield(msg), BADGE_COLOR[worst])
    link = next((r[5] for r in items if r[5]), "")
    return "[%s](%s)" % (img, link) if link else img


def main():
    gen = json.load(open(os.path.join(ROOT, "docs", "algo.generated.json"), encoding="utf-8"))["algorithms"]
    ev = json.load(open(os.path.join(ROOT, "docs", "evidence.json"), encoding="utf-8"))["algorithms"]
    rows = []
    for a in gen:
        d = os.path.join(ROOT, "algos", a["dir"])
        st = ev[a["id"]]["evidence"] if a["id"] in ev else "pending"
        rows.append((a["category"], a["id"], st, kat_source(d), a.get("tier", ""),
                     "docs/algorithms/%s.md#%s" % (a["category"], anchor(a["id"])), a["family"]))
    n_gen = len(rows)
    norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
    have = {norm(x) for a in gen for x in [a["id"]] + a.get("aliases", [])}
    staged = []
    # import batch reports: rows closed after remaining_status.csv was written
    closed = {}
    for f in sorted(glob.glob(REPORTS)):
        for x in csv.DictReader(open(f, encoding="utf-8", errors="replace")):
            closed[norm(x["row_id"])] = x["result"].strip()
    n_stage = 0
    if os.path.isdir(STAGE):
        for r, ds, fs in os.walk(STAGE):
            if "algo.toml" in fs:
                staged.append(norm(os.path.basename(r)))
                if staged[-1] in have:
                    continue
                rel = os.path.relpath(r, STAGE).replace(os.sep, "/").split("/")
                rows.append((rel[0], rel[-1], "staged", kat_source(r), "unverified", "", rel[-2] if len(rel) > 2 else rel[-1]))
                n_stage += 1
    n_plan = 0
    if os.path.exists(REMAIN):
        for x in csv.DictReader(open(REMAIN, encoding="utf-8")):
            k = norm(x["id"])
            if x["final"] in ("present", "duplicate") or closed.get(k) in ("present", "duplicate"):
                continue
            if k in staged or (len(k) >= 5 and any(s.startswith(k) for s in staged)):
                continue
            cat = (x.get("category") or "").strip() or "other"
            reason = {"blocked": "needs a shared dependency, port or trait", "not-done": "being sourced",
                      "owner": "later phase (protocols)", "maybe-duplicate": "duplicate check pending"}.get(x["final"], x["final"])
            rows.append((cat, x["id"], "planned", reason, "", next(urls(x.get("upstream") or ""), ""), x["id"]))
            n_plan += 1
    by = collections.defaultdict(list)
    for r in rows:
        by[r[0]].append(r)
    cnt = collections.Counter(r[2] for r in rows)
    order = ORDER
    names = {"aead": "Authenticated encryption", "aeadnsec": "Authenticated encryption (secret nonce)", "block": "Block ciphers", "checksum": "Checksums", "drbg": "DRBG",
             "encoding": "Encodings", "h2c": "Hash to curve", "hash": "Hash functions", "kdf": "Key derivation",
             "kem": "Key encapsulation (KEM)", "kex": "Key exchange", "mac": "MAC", "mode": "Block cipher modes",
             "oprf": "OPRF", "pake": "PAKE", "pke": "Public-key encryption", "prng": "PRNG", "pwhash": "Password hashing",
             "rng": "RNG", "sign": "Digital signatures", "stream": "Stream ciphers", "threshold": "Threshold",
             "xof": "XOF", "zk": "Zero knowledge"}
    head_txt = open(os.path.join(ROOT, "tools", "readme_head.md"), encoding="utf-8").read().rstrip() + "\n"
    out = [head_txt, "<!-- ALGOS:BEGIN (generated by tools/readme_algos.py; do not edit by hand) -->", "",
           "One badge per family: the label is the family, the message counts its variants by status, the colour is the "
           "least proven status in the family. Click a badge for source, documentation and reference links "
           "([all pages](docs/algorithms/README.md)). Every algorithm's fixed number and upstream source (repository "
           "and commit, archive or crate) is in [docs/algo-index.json](docs/algo-index.json).", "",
           "**%d algorithms in %d families.** " % (len(rows), len({(r[0], r[6]) for r in rows})) + " · ".join(
               "%s %s %d" % (m, txt.split(",")[0].split(":")[0], cnt.get([k for k, v in MARK.items() if v == m][0], 0))
               for m, txt in LEGEND), "",
           "<sub>" + " · ".join("%s %s" % (m, txt) for m, txt in LEGEND) + ". KAT vector sources: NIST KAT, NIST "
           "ACVP/CAVP, RFC, Wycheproof, standards' and authors' vectors. ⚠ = tier broken (kept for completeness and "
           "interoperability, not for new security use).</sub>", ""]
    for cat in sorted(by, key=lambda c: (-len(by[c]), c)):
        items = sorted(by[cat], key=lambda r: (order[r[2]], r[1].lower()))
        ks = collections.Counter(r[3] for r in items if r[2] != "planned")
        out.append("### %s <sub>%d</sub>" % (names.get(cat, cat.title()), len(items)))
        if ks:
            out.append("<sub>" + " · ".join("%s %d" % (k, v) for k, v in ks.most_common()) + "</sub>")
        out.append("")
        fams = collections.defaultdict(list)
        for r in items:
            fams[r[6]].append(r)
        out.append(" ".join(badge(f, fams[f]) for f in sorted(fams, key=lambda f: (min(ORDER[r[2]] for r in fams[f]), f.lower()))))
        out.append("")
    out.append("<!-- ALGOS:END -->")
    p = os.path.join(ROOT, "README.md")
    open(p, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    print("listed", len(rows), "| library", n_gen, "| staged", n_stage,
          "| planned rows", n_plan, "| by status", dict(cnt))


if __name__ == "__main__":
    main()
