#!/usr/bin/env python3
"""Generate docs/algorithms/<category>.md: every algorithm with its external links (source, documentation, standards,
test vectors, references).

Links come only from the repository's own metadata, never guessed:
  algo.toml (upstream url / repo+commit / crate, comments), upstream/ORIGIN.md, kat/README.md, kat/*.json,
  the leading doc comment of glue.rs;
plus two links that follow directly from a recorded value: crates.io / docs.rs pages of a pinned crate, and the
rfc-editor.org page of an RFC named in `standards`. The links are listed as recorded; they are not fetched here.
Usage: python tools/algo_links.py [--check]"""
import collections
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "algorithms")
URL = re.compile(r"https?://[^\s\"'`<>|\\)\]}]+(?:\([^\s\"'`<>)]*\)[^\s\"'`<>|\\)\]}]*)*")
GROUPS = ("Source", "Documentation", "Standards", "Test vectors", "References")


def read(p, limit=None):
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read(limit) if limit else f.read()
    except OSError:
        return ""


def urls(text):
    for u in URL.findall(text):
        u = re.sub(r"@[0-9a-f]{7,40}$", "", u.rstrip(".,;:*_"))
        host = re.sub(r"^https?://", "", u).split("/")[0]
        if "." in host and "{" not in u and "$" not in u and "<" not in u and not host.startswith(("localhost", "127.", "example.")):
            yield u


def comment_lines(text, mark):
    return "\n".join(l for l in text.splitlines() if l.lstrip().startswith(mark))


def links_of(a):
    d = os.path.join(ROOT, "algos", a["dir"])
    got = {g: [] for g in GROUPS}
    seen = set()

    def add(group, u):
        k = u.rstrip("/")
        if k not in seen and not any(s.startswith(k + "/tree/") for s in seen):
            seen.add(k)
            got[group].append(u)

    up = a.get("upstream") or {}
    if up.get("url"):
        add("Source", up["url"])
    if up.get("repo") and up["repo"].startswith("http"):
        repo = up["repo"].rstrip("/")
        c = up.get("commit", "")
        if re.fullmatch(r"[0-9a-f]{7,40}", c) and re.match(r"https://github\.com/[^/]+/[^/]+?(\.git)?$", repo):
            add("Source", "%s/tree/%s" % (re.sub(r"\.git$", "", repo), c))
        else:
            add("Source", repo)
    if up.get("crate"):
        v = (up.get("version") or "").lstrip("=")
        add("Source", "https://crates.io/crates/%s/%s" % (up["crate"], v) if v else "https://crates.io/crates/%s" % up["crate"])
        add("Documentation", "https://docs.rs/%s/%s" % (up["crate"], v or "latest"))
    for s in a.get("standards") or []:
        for u in urls(s):
            add("Standards", u)
        for n in re.findall(r"\bRFC ?(\d{3,5})\b", s):
            add("Standards", "https://www.rfc-editor.org/rfc/rfc%s" % n)
    for u in urls(read(os.path.join(d, "upstream", "ORIGIN.md"))):
        add("Source", u)
    kd = os.path.join(d, "kat")
    if os.path.isdir(kd):
        for f in sorted(os.listdir(kd)):
            if f == "README.md" or f.endswith(".json"):
                for u in urls(read(os.path.join(kd, f), 20000)):
                    add("Test vectors", u)
    for u in urls(comment_lines(read(os.path.join(d, "algo.toml")), "#")):
        add("References", u)
    for u in urls(comment_lines(read(os.path.join(d, "glue.rs"), 6000), "//")):
        add("References", u)
    return got


def anchor(aid):
    return re.sub(r"[^a-z0-9_-]", "", aid.lower())


EVIDENCE = os.path.join(ROOT, "docs", "evidence.json")
EV_LABEL = {"kat": "KAT verified", "self-tested": "self-tested", "upstream-limited": "upstream limited",
            "pending": "pending"}
SECURITY = {"broken": "broken (do not use for security)", "legacy": "legacy", "research": "research"}


_EV = {}


def evidence():
    if not _EV and os.path.exists(EVIDENCE):
        _EV.update(json.load(open(EVIDENCE, encoding="utf-8"))["algorithms"])
    return _EV


def evidence_meta(a):
    """Page line: what was shown (docs/evidence.json, from test results), API access and security status from the tier."""
    ev = evidence().get(a["id"])
    meta = []
    if ev:
        e = EV_LABEL[ev["evidence"]]
        if ev["evidence"] == "kat":
            e += " (%s)" % ev["vectors"]
        elif ev["evidence"] == "upstream-limited":
            e += ": %s" % ev["limit"]
        elif "not_run" in ev:
            e += ": the full check was not run, %s" % ev["not_run"]
        meta.append("evidence: %s" % e)
    tier = a.get("tier", "")
    meta.append("API: %s" % ("safe API" if tier in ("safe", "standard") else "root API"))
    if tier in SECURITY:
        meta.append("security: %s" % SECURITY[tier])
    return meta


def pages():  # noqa: D103
    gen = json.load(open(os.path.join(ROOT, "docs", "algo.generated.json"), encoding="utf-8"))["algorithms"]
    by = collections.defaultdict(list)
    for a in gen:
        by[a["category"]].append(a)
    res = {}
    nolink = []
    for cat, items in sorted(by.items()):
        out = ["# %s algorithms" % cat, "",
               "<!-- generated by tools/algo_links.py; do not edit by hand -->", "",
               "%d algorithms. Links are the ones recorded in each algorithm's metadata." % len(items), ""]
        for a in sorted(items, key=lambda x: x["id"].lower()):
            got = links_of(a)
            out.append('<a id="%s"></a>' % anchor(a["id"]))
            out.append("## %s" % a["id"])
            meta = evidence_meta(a)
            lic = (a.get("upstream") or {}).get("license")
            if lic:
                meta.append("license: %s" % lic)
            if a.get("standards"):
                meta.append("standards: %s" % "; ".join(a["standards"]))
            out += ["", " · ".join(meta), "", "- Code: [algos/%s](../../algos/%s)" % (a["dir"], a["dir"])]
            for g in GROUPS:
                if got[g]:
                    out.append("- %s: %s" % (g, " ".join("<%s>" % u for u in got[g])))
            out.append("")
            if not any(got[g] for g in GROUPS):
                nolink.append(a["id"])
        res[cat + ".md"] = "\n".join(out)
    idx = ["# Algorithm links", "", "<!-- generated by tools/algo_links.py; do not edit by hand -->", ""]
    idx += ["- [%s](%s.md): %d" % (c, c, len(v)) for c, v in sorted(by.items())]
    res["README.md"] = "\n".join(idx) + "\n"
    return res, len(gen), nolink


def main():
    res, n, nolink = pages()
    if "--check" in sys.argv:
        stale = [f for f, t in res.items() if read(os.path.join(OUT, f)) != t]
        print("stale: %s" % stale if stale else "docs/algorithms up to date")
        sys.exit(1 if stale else 0)
    os.makedirs(OUT, exist_ok=True)
    for f in os.listdir(OUT):
        if f.endswith(".md") and f not in res:
            os.remove(os.path.join(OUT, f))
    for f, t in res.items():
        with open(os.path.join(OUT, f), "w", encoding="utf-8", newline="\n") as h:
            h.write(t)
    print("%d algorithms, %d pages, without any external link: %d" % (n, len(res) - 1, len(nolink)))
    for a in nolink:
        print("  no link:", a)


if __name__ == "__main__":
    main()
