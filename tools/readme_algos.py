#!/usr/bin/env python3
"""The README badges: which test vectors an algorithm has (kat_source, also used by tools/evidence.py) and one badge per
family (badge, used by tools/readme_build.py)."""
import collections, html, os, re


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
