#!/usr/bin/env python3
"""The release gate: a version of NextSSL, CommonSSL and TinySSL is published to every registry, or not at all.

    python3 tools/release_ready.py            the table of packages (registry x product) and what is missing
    python3 tools/release_ready.py --gate     exit 1 while a package is missing, before anything is built or published

Owner decision 2026-12-17: no release starts until every product has its package for every language, so that nothing is
left for a later CI run. A package counts when ci.yml has a job that builds, tests and publishes it; the products'
list is RELEASED in tools/install_data.py. Job guard of ci.yml runs --gate when publish = yes.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import install_data  # noqa: E402

REGISTRY = {"python": "PyPI", "javascript": "npm", "deno": "JSR", "go": "Go module", "rust": "crates.io",
            "dotnet": "NuGet", "java": "Maven Central", "php": "Packagist", "dart": "pub.dev", "ruby": "RubyGems",
            "elixir": "Hex", "lua": "LuaRocks", "apt": "apt", "c": "GitHub release archive"}


def packages():
    """(language key, product) -> True when the package exists."""
    keys = [row[0] for row in install_data.LANGS]
    if set(keys) != set(REGISTRY):
        sys.exit("release_ready: REGISTRY and install_data.LANGS differ: %s" % sorted(set(keys) ^ set(REGISTRY)))
    return {(k, p): p == "nextssl" or k == "c" or k in install_data.RELEASED
            for k in keys for p, _, _ in install_data.COLUMNS}


def main():
    if sys.argv[1:] not in ([], ["--gate"]):
        sys.exit(__doc__)
    have = packages()
    names = [p for p, _, _ in install_data.COLUMNS]
    print("%-24s%s" % ("", "".join("%-12s" % n for n in names)))
    for k, reg in REGISTRY.items():
        print("%-24s%s" % (reg, "".join("%-12s" % ("ready" if have[k, p] else "MISSING") for p in names)))
    missing = ["%s on %s" % (p, REGISTRY[k]) for (k, p), ok in have.items() if not ok]
    print("%d of %d packages ready, %d missing" % (len(have) - len(missing), len(have), len(missing)))
    if missing and sys.argv[1:]:
        print("::error::no release: packages missing: " + ", ".join(missing))
        sys.exit(1)


if __name__ == "__main__":
    main()
