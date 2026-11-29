#!/usr/bin/env python3
"""Regenerate the algorithm list in README.md (between <!-- ALGOS:BEGIN --> and <!-- ALGOS:END -->).

Universe = every crate in docs/algo.generated.json + crates staged in D:/Dev/kat_work/stage_1129/algos (if present)
+ every still-open row of D:/Dev/kat_work/import/remaining_status.csv (if present). Every label is taken from data:
- status: committed and CI-tested / imported (uncommitted) / staged / planned (with reason);
- KAT source: from the crate's kat file + algo.toml text (NIST/ACVP, RFC, Wycheproof, authors' package, none).
Nothing is called "verified" unless it is committed (CI replays the KATs of committed crates).
GitHub strips HTML colour styles, so colour is shown with coloured status marks.
Usage: python tools/readme_algos.py"""
import csv, json, os, re, subprocess, collections, html

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGE = r"D:/Dev/kat_work/stage_1129/algos"
REMAIN = r"D:/Dev/kat_work/import/remaining_status.csv"

MARK = {
    "ci": "🟢", "imported": "🟡", "staged": "🔵", "planned": "⚪", "nocode": "⚫",
}
# Inline tag colours (rendered by the project site; github.com strips style and shows plain <kbd> tags).
STYLE = {
    "ci": "background:#12351f;color:#7ee787;border:1px solid #238636;border-radius:6px;padding:2px 8px",
    "imported": "background:#3b2f0b;color:#e3b341;border:1px solid #9e6a03;border-radius:6px;padding:2px 8px",
    "staged": "background:#0c2d4a;color:#79c0ff;border:1px solid #1f6feb;border-radius:6px;padding:2px 8px",
    "planned": "background:#2a2a2a;color:#c9d1d9;border:1px solid #484f58;border-radius:6px;padding:2px 8px",
}
LEGEND = [
    ("🟢", "in the library, builds on Linux/Windows/wasm, KATs replayed in CI"),
    ("🟡", "imported (verbatim upstream wired), build/KAT pass in progress"),
    ("🔵", "code staged for import"),
    ("⚪", "planned: source found or being sourced"),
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


def main():
    gen = json.load(open(os.path.join(ROOT, "docs", "algo.generated.json"), encoding="utf-8"))["algorithms"]
    head = set(subprocess.run(["git", "ls-tree", "-r", "--name-only", "HEAD", "algos"], cwd=ROOT,
                              capture_output=True, text=True).stdout.split())
    rows = []
    for a in gen:
        d = os.path.join(ROOT, "algos", a["dir"])
        committed = ("algos/%s/algo.toml" % a["dir"]) in head
        st = "ci" if committed else "imported"
        rows.append((a["category"], a["id"], st, kat_source(d), a.get("tier", "")))
    n_gen = len(rows)
    n_stage = 0
    if os.path.isdir(STAGE):
        for r, ds, fs in os.walk(STAGE):
            if "algo.toml" in fs:
                rel = os.path.relpath(r, STAGE).replace(os.sep, "/").split("/")
                rows.append((rel[0], rel[-1], "staged", kat_source(r), "unverified"))
                n_stage += 1
    n_plan = 0
    if os.path.exists(REMAIN):
        for x in csv.DictReader(open(REMAIN, encoding="utf-8")):
            if x["final"] in ("present", "duplicate"):
                continue
            cat = (x.get("category") or "").strip() or "other"
            reason = {"blocked": "needs a shared dependency, port or trait", "not-done": "being sourced",
                      "owner": "later phase (protocols)", "maybe-duplicate": "duplicate check pending"}.get(x["final"], x["final"])
            rows.append((cat, x["id"], "planned", reason, ""))
            n_plan += 1
    by = collections.defaultdict(list)
    for r in rows:
        by[r[0]].append(r)
    cnt = collections.Counter(r[2] for r in rows)
    order = {"ci": 0, "imported": 1, "staged": 2, "planned": 3}
    names = {"aead": "Authenticated encryption", "block": "Block ciphers", "checksum": "Checksums", "drbg": "DRBG",
             "encoding": "Encodings", "h2c": "Hash to curve", "hash": "Hash functions", "kdf": "Key derivation",
             "kem": "Key encapsulation (KEM)", "kex": "Key exchange", "mac": "MAC", "mode": "Block cipher modes",
             "oprf": "OPRF", "pake": "PAKE", "pke": "Public-key encryption", "prng": "PRNG", "pwhash": "Password hashing",
             "rng": "RNG", "sign": "Digital signatures", "stream": "Stream ciphers", "threshold": "Threshold",
             "xof": "XOF", "zk": "Zero knowledge"}
    head_txt = open(os.path.join(ROOT, "tools", "readme_head.md"), encoding="utf-8").read().rstrip() + "\n"
    out = [head_txt, "<!-- ALGOS:BEGIN (generated by tools/readme_algos.py; do not edit by hand) -->", "",
           "**%d algorithms listed.** " % len(rows) + " · ".join(
               "%s %s %d" % (m, txt.split(",")[0].split(":")[0], cnt.get([k for k, v in MARK.items() if v == m][0], 0))
               for m, txt in LEGEND), "",
           "<sub>" + " · ".join("%s %s" % (m, txt) for m, txt in LEGEND) + ". KAT vector sources: NIST KAT, NIST "
           "ACVP/CAVP, RFC, Wycheproof, standards' and authors' vectors; only 🟢 are replayed in CI.</sub>", ""]
    for cat in sorted(by, key=lambda c: (-len(by[c]), c)):
        items = sorted(by[cat], key=lambda r: (order[r[2]], r[1].lower()))
        ks = collections.Counter(r[3] for r in items if r[2] != "planned")
        out.append("### %s <sub>%d</sub>" % (names.get(cat, cat.title()), len(items)))
        if ks:
            out.append("<sub>" + " · ".join("%s %d" % (k, v) for k, v in ks.most_common()) + "</sub>")
        out.append("")
        out.append(" ".join('<kbd style="%s">%s %s</kbd>' % (STYLE[st], MARK[st], html.escape(aid)) for _, aid, st, _, _ in items))
        out.append("")
    out.append("<!-- ALGOS:END -->")
    p = os.path.join(ROOT, "README.md")
    open(p, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    print("listed", len(rows), "| library", n_gen, "(committed", cnt["ci"], "+ imported", cnt["imported"], ") | staged", n_stage,
          "| planned rows", n_plan, "| by status", dict(cnt))


if __name__ == "__main__":
    main()
