#!/usr/bin/env python3
"""Speed charts of README.md and docs/WHY_FASTER.md, drawn from docs/bench.json (called by tools/readme_build.py).

One bar per operation: NextSSL speed divided by OpenSSL speed, both measured as `openssl speed` measures. The crate
shown is the one the CommonSSL profile picks (profiles/commonssl.toml [impl]), so a bar is what a user of the safe API
gets, not the best of several. A chart shows the rows of GROUPS where NextSSL is ahead; the rows where it is not are
named in the text under the charts (`slower`), and docs/bench.md has every row.
"""
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AHEAD = 1.05   # below this a difference is within what two runs differ by: not drawn as a win
BEHIND = 0.95

THEMES = {"light": dict(bg="#ffffff", ink="#191919", ink2="#666666", grid="#e7e7e7", bar="#257de0"),
          "dark": dict(bg="#191919", ink="#efefef", ink2="#9c9c9c", grid="#303030", bar="#338ced")}

# the fast variants of an id (the same list as tools/bench/run.py)
VARIANT = re.compile(r"-(libcrux|aegisc|ring|ossl|asm|sodium|s2n|native|linux|avx2|graviola)$")

SIZE = {"bulk16": "16 B", "bulk256": "256 B", "bulk1024": "1 KiB", "bulk": "16 KiB", "bulk4194304": "4 MiB"}

# file name, title, [(core id, label, operations)]
GROUPS = [
    ("post-quantum", "Post-quantum: key exchange and signatures", [
        ("ml-kem-768", "ML-KEM-768", ("keygen", "encaps", "decaps")),
        ("ml-kem-1024", "ML-KEM-1024", ("keygen", "encaps", "decaps")),
        ("ml-dsa-65", "ML-DSA-65", ("keygen", "sign", "verify")),
        ("ml-dsa-87", "ML-DSA-87", ("keygen", "sign", "verify")),
        ("slh-dsa-sha2-256f", "SLH-DSA-SHA2-256f", ("keygen", "sign", "verify")),
        ("slh-dsa-shake-256f", "SLH-DSA-SHAKE-256f", ("keygen", "sign", "verify")),
    ]),
    ("symmetric", "Encryption, hashes and MACs", [
        ("aes-256-gcm-siv", "AES-256-GCM-SIV", ("bulk16", "bulk1024", "bulk")),
        ("aes-256-ctr", "AES-256-CTR", ("bulk16", "bulk1024", "bulk")),
        ("aes-256-gcm", "AES-256-GCM", ("bulk16", "bulk1024", "bulk")),
        ("chacha20-poly1305", "ChaCha20-Poly1305", ("bulk16", "bulk1024", "bulk")),
        ("blake2b-512", "BLAKE2b-512", ("bulk16", "bulk1024", "bulk")),
        ("sha384", "SHA-384", ("bulk16", "bulk1024", "bulk")),
        ("sha3-512", "SHA3-512", ("bulk16", "bulk1024", "bulk")),
        ("hmac-sha256", "HMAC-SHA-256", ("bulk16", "bulk1024", "bulk")),
        ("hmac-sha512", "HMAC-SHA-512", ("bulk16", "bulk1024", "bulk")),
    ]),
    ("curves", "Elliptic curves", [
        ("x25519", "X25519", ("derive",)),
        ("ed25519", "Ed25519", ("sign", "verify")),
        ("ecdh-p521", "ECDH P-521", ("derive",)),
        ("ecdsa-p521", "ECDSA P-521", ("sign", "verify")),
    ]),
]


def routed(bench):
    """(core id, op) -> row of the crate the CommonSSL profile uses for that id."""
    impl = tomllib.loads((ROOT / "profiles/commonssl.toml").read_text(encoding="utf-8")).get("impl", {})
    rows = {(r["id"], r["op"]): r for r in bench["rows"]}
    bases = {i for i, _ in rows if not VARIANT.search(i)}
    out = {}
    for (i, op) in rows:
        if i in bases:
            r = rows.get((impl.get(i, i), op))
            if r and r.get("ratio"):
                out[(i, op)] = r
    return out


def chart_rows(bench, group):
    best = routed(bench)
    return [("%s %s" % (label, SIZE.get(op, op)), best[(i, op)]["ratio"])
            for i, label, ops in group[2] for op in ops
            if (i, op) in best and best[(i, op)]["ratio"] >= AHEAD]


def svg(title, rows, mode):
    t = THEMES[mode]
    left, right, row, bar, top = 236, 64, 24, 14, 86
    width, plot = 860, 860 - left - right
    top_tick = max(2, int(max(v for _, v in rows)) + 1)
    step = 1 if top_tick <= 8 else 2
    
    def x(v):
        return left + plot * v / top_tick

    bottom = top + row * len(rows)
    height = bottom + 34
    font = "font-family=\"-apple-system,'Segoe UI',Helvetica,Arial,sans-serif\""
    o = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" %s>'
         % (width, height, width, height, font),
         "<title>%s: NextSSL speed as a multiple of OpenSSL</title>" % title,
         '<rect width="%d" height="%d" rx="8" fill="%s"/>' % (width, height, t["bg"]),
         '<text x="20" y="30" font-size="16" font-weight="600" fill="%s">%s</text>' % (t["ink"], title),
         '<text x="20" y="50" font-size="12" fill="%s">Speed as a multiple of OpenSSL 3.5.6. Longer is faster.</text>' % t["ink2"]]
    for k in range(0, top_tick + 1, step):
        o.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s"/>' % (x(k), top - 4, x(k), bottom, t["grid"]))
        o.append('<text x="%.1f" y="%d" font-size="12" text-anchor="middle" fill="%s">%d×</text>' % (x(k), bottom + 18, t["ink2"], k))
    for n, (label, v) in enumerate(rows):
        y = top + n * row + (row - bar) / 2
        w = x(v) - left
        o.append('<text x="%d" y="%.1f" font-size="13" text-anchor="end" fill="%s">%s</text>' % (left - 10, y + 11.5, t["ink"], label))
        o.append('<path d="M%d %.1fh%.1fa4 4 0 0 1 4 4v%da4 4 0 0 1 -4 4h-%.1fz" fill="%s"/>' % (left, y, w - 4, bar - 8, w - 4, t["bar"]))
        o.append('<text x="%.1f" y="%.1f" font-size="12" font-weight="600" fill="%s">%.2f×</text>' % (x(v) + 7, y + 11.5, t["ink"], v))
    o.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s" stroke-width="1.5" stroke-dasharray="6 4"/>'
             % (x(1), top - 4, x(1), bottom, t["ink2"]))
    o.append('<text x="%.1f" y="%d" font-size="12" text-anchor="middle" fill="%s">OpenSSL = 1×</text>' % (x(1), top - 9, t["ink2"]))
    return "\n".join(o + ["</svg>"]) + "\n"


def files(bench):
    return {"assets/speed/%s-%s.svg" % (g[0], mode): svg(g[1], chart_rows(bench, g), mode) for g in GROUPS for mode in THEMES}


def images(bench, prefix=""):
    """The charts as linked pictures; `prefix` is the way from the page to the repository root."""
    out = []
    for group in GROUPS:
        name, title, rows = group[0], group[1], chart_rows(bench, group)
        alt = "%s, speed as a multiple of OpenSSL: %s" % (title, ", ".join("%s %.2f" % r for r in rows))
        out.append('<p align="center"><a href="%sdocs/bench.md"><picture><source media="(prefers-color-scheme: dark)" '
                   'srcset="%sassets/speed/%s-dark.svg" /><img src="%sassets/speed/%s-light.svg" width="860" alt="%s" />'
                   "</picture></a></p>" % (prefix, prefix, name, prefix, name, alt))
    return "\n".join(out)


def summary(bench):
    """One line on the rest: how many rows are ahead, level and behind, and which are behind."""
    best = routed(bench)
    up = sum(r["ratio"] >= AHEAD for r in best.values())
    down = {k: r for k, r in best.items() if r["ratio"] <= BEHIND}
    slow = {}
    for (i, op), r in sorted(down.items()):
        slow.setdefault(i, []).append("%s %.2f×" % (SIZE.get(op, op), r["ratio"]))
    text = "Of %d measured operations, NextSSL is ahead in %d, level (within 5 %%) in %d and behind in %d." % (
        len(best), up, len(best) - up - len(down), len(down))
    return text, slow
