#!/usr/bin/env python3
"""The README badges: which test vectors an algorithm has (kat_source, also used by tools/evidence.py) and one badge per
family (badge, used by tools/readme_build.py)."""
import collections, html, json, os, re


def kat_vectors(text):
    """Number of test cases in one kat file (JSON; other files count 0)."""
    try:
        doc = json.loads(text)
    except ValueError:
        return 0
    vec = doc.get("vectors") if isinstance(doc, dict) else None
    if isinstance(vec, list):
        return len(vec)

    # other published formats (Wycheproof testGroups/tests, ACVP, RFC sections) that a crate's own test reads:
    # every object inside a list counts once, the innermost ones (the test cases) only
    def cases(x):
        if isinstance(x, dict):
            return sum(cases(v) for v in x.values())
        if isinstance(x, list):
            return sum(cases(v) or (1 if isinstance(v, dict) else 0) for v in x)
        return 0

    return cases(doc)


_SUPERCOP = None


def supercop_passed():
    """Ids whose SUPERCOP test (try.c, through the C ABI) prints the primitive's published checksumsmall
    (tools/supercop/passed.txt; tools/supercop_try.py --expect checks every one of them in each release)."""
    global _SUPERCOP
    if _SUPERCOP is None:
        p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "supercop", "passed.txt")
        _SUPERCOP = set(open(p).read().split()) if os.path.exists(p) else set()
    return _SUPERCOP


def kat_replayed(d, kind):
    """True when a test replays the crate's kat files: the registry (every hash and encoding file, and any file
    marked "replay": "registry") or the crate's own tests (glue.rs reads its kat/ folder), or SUPERCOP's published
    checksum is reproduced (supercop_passed)."""
    if os.path.basename(os.path.normpath(d)) in supercop_passed():
        return True
    kd = os.path.join(d, "kat")
    docs = []
    if os.path.isdir(kd):
        for f in sorted(os.listdir(kd)):
            if f.endswith(".json"):
                t = open(os.path.join(kd, f), encoding="utf-8", errors="replace").read()
                if kat_vectors(t):
                    docs.append(json.loads(t))
    if not docs:
        return False
    if kind in ("hash", "encoding") or any(doc.get("replay") == "registry" for doc in docs):
        return True
    g = os.path.join(d, "glue.rs")
    return os.path.exists(g) and re.search(r'"kat"|kat/', open(g, encoding="utf-8", errors="replace").read()) is not None


# Parts of a `source` text that name vectors made by us: a second implementation written for the test, or the output of the
# very code that is wrapped. They catch porting and build errors but nobody published them, so they are not "kat".
OWN_PART = re.compile(
    r"(outputs? of |computed (with|by) |key pairs and |separate Python |independent Python reference|reference-\*|"
    r"a Python version |Python reference of |Python hashlib: |the original Python code run|"
    r"differential against (passlib|shamir_mnemonic|the original))", re.I)
# Remarks that may stand next to such a part and name no other origin.
REMARK = re.compile(r"(no published |the published Botan|scalars derived |passwords of |upstream has only |with the IV of |fixed and seeded|"
                    r"generator |_split_secret|the upstream |GF\()", re.I)


def own_vectors(d):
    """True when every kat file with vectors says (in `source`) that all of them were made by us."""
    kd, own = os.path.join(d, "kat"), False
    for f in sorted(os.listdir(kd)) if os.path.isdir(kd) else []:
        if not f.endswith(".json"):
            continue
        t = open(os.path.join(kd, f), encoding="utf-8", errors="replace").read()
        if not kat_vectors(t):
            continue
        doc = json.loads(t)
        src = str(doc.get("source") or "") if isinstance(doc, dict) else ""
        # the file says so itself: own vectors, or outputs recorded from an upstream build
        if re.match(r"own reference vectors", src, re.I) or re.search(r"\bnot published(?: vectors)?\.?$", src, re.I):
            own = True
            continue
        parts = [p.strip() for p in src.split(";") if p.strip()]
        made = [p for p in parts if OWN_PART.match(p)]
        if not made or "plus the vectors printed" in src or any(p not in made and not REMARK.match(p) for p in parts):
            return False
        own = True
    return own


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
            n_vec += kat_vectors(t)
    t = " ".join(texts)
    if n_vec == 0 and os.path.basename(os.path.normpath(d)) in supercop_passed():
        return "SUPERCOP published checksum"
    if n_vec == 0 and re.search(r'"vectors"\s*:\s*\[\s*\]', t):
        return "no KAT yet"
    if own_vectors(d):
        return "own reference vectors"
    pats = ((r"independent implementation: OpenSSL", "differential vs OpenSSL"),
            (r"ACVP|CAVP|CAVS", "NIST ACVP/CAVP vectors"), (r"\.rsp|PQCkemKAT|PQCsignKAT|NIST|FIPS|SP 800", "NIST KAT"),
            (r"Wycheproof", "Wycheproof"), (r"\bRFC ?\d+", "RFC test vectors"), (r"ISO/IEC|GOST|STB|GB/T|KS X|DSTU", "standard's test vectors"),
            (r"eSTREAM|ECRYPT|CAESAR|SUPERCOP|ShortMsgKAT|LongMsgKAT", "competition KAT (authors' package)"))
    # The kat files say where the vectors come from; algo.toml is only a fallback (its `standards` list names the
    # spec, e.g. "NIST SP 800-56A", which says nothing about the vectors: Wycheproof ECDH files were labelled "NIST KAT").
    for scope in (" ".join(texts[1:]), t):
        for pat, lab in pats:
            if re.search(pat, scope):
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
