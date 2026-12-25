#!/usr/bin/env python3
"""Write docs/release_sizes.json (NextSSL) and the packages and release files in docs/product_sizes.json (CommonSSL,
TinySSL): the size of every file of a release and of every package on its registry.

tools/readme_build.py puts the numbers into README.md. Run it by hand after a release, when all registries have the
version:

    python3 tools/release_sizes.py             sizes as the servers report them
    python3 tools/release_sizes.py --library   also the unpacked library of each platform; this downloads the archives
                                               (about 3 GB, nothing is kept), so run it on a CI machine
"""
import json
import os
import pathlib
import sys
import tarfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import release_info  # noqa: E402

OUT = ROOT / "docs" / "release_sizes.json"
PRODUCTS = ROOT / "docs" / "product_sizes.json"
REPO = "QudsLab/NextSSL"
LIBRARY = (".so", ".dylib", ".dll", "/nextssl_wasm.wasm")


def get(url):
    head = {"User-Agent": "nextssl-release-sizes"}
    if url.startswith("https://api.github.com/") and os.environ.get("GH_TOKEN"):
        head["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    return urllib.request.urlopen(urllib.request.Request(url, headers=head), timeout=120)


def length(url):
    with get(url) as r:
        return len(r.read())


def packages(ver):
    with get(f"https://jsr.io/@qudslab/nextssl/{ver}_meta.json") as r:
        jsr = sum(f["size"] for f in json.load(r)["manifest"].values())
    with get(f"https://pypi.org/pypi/nextssl/{ver}/json") as r:
        pypi = next(u["size"] for u in json.load(r)["urls"] if u["filename"].endswith(".whl"))
    return {
        "pypi": pypi, "jsr": jsr,
        "npm": length(f"https://registry.npmjs.org/nextssl/-/nextssl-{ver}.tgz"),
        "go": length(f"https://proxy.golang.org/github.com/!quds!lab/!next!s!s!l/bindings/go/@v/v{ver}.zip"),
        "packagist": length(f"https://api.github.com/repos/QudsLab/nextssl-php/zipball/v{ver}"),
        "maven": length(f"https://repo1.maven.org/maven2/io/github/qudslab/nextssl/{ver}/nextssl-{ver}.jar"),
        "pub": length(f"https://pub.dev/api/archives/nextssl-{ver}.tar.gz"),
        "crates": length(f"https://static.crates.io/crates/nextssl/nextssl-{ver}.crate"),
        "rubygems": length(f"https://rubygems.org/downloads/nextssl-{ver}.gem"),
        "nuget": length(f"https://api.nuget.org/v3-flatcontainer/nextssl/{ver}/nextssl.{ver}.nupkg"),
        "hex": length(f"https://repo.hex.pm/tarballs/nextssl-{ver}.tar"),
    }


def product(p, ver, assets, debs):
    """CommonSSL or TinySSL: what each package manager downloads (Windows x64 where a package is per platform)."""
    with get(f"https://jsr.io/@qudslab/{p}/{ver}_meta.json") as r:
        jsr = sum(f["size"] for f in json.load(r)["manifest"].values())
    crates = "https://static.crates.io/crates"
    maven = f"https://repo1.maven.org/maven2/io/github/qudslab/{p}/{ver}/{p}-{ver}.jar"
    return {
        "pypi": assets[f"{p}-{ver}-py3-none-win_amd64.whl"], "jsr": jsr,
        "npm": length(f"https://registry.npmjs.org/{p}/-/{p}-{ver}.tgz"),
        "go": length(f"https://proxy.golang.org/github.com/!quds!lab/!next!s!s!l/{p}/@v/v{ver}.zip"),
        "packagist": length(f"https://api.github.com/repos/QudsLab/{p}-php/zipball/v{ver}"),
        "maven": length(maven),
        "pub": length(f"https://pub.dev/api/archives/{p}-{ver}.tar.gz"),
        "crates": length(f"{crates}/{p}/{p}-{ver}.crate")
        + length(f"{crates}/{p}-windows-x64/{p}-windows-x64-{ver}.crate"),
        "rubygems": length(f"https://rubygems.org/downloads/{p}-{ver}-x64-mingw-ucrt.gem"),
        "nuget": length(f"https://api.nuget.org/v3-flatcontainer/{p}/{ver}/{p}.{ver}.nupkg"),
        "hex": length(f"https://repo.hex.pm/tarballs/{p}-{ver}.tar"),
        "luarocks": assets[f"{p}-lua-{ver}.tar.gz"],
        "apt": debs[f"{p}_{ver}_amd64.deb"]["size"],
    }


def products(ver, debs):
    d = json.loads(PRODUCTS.read_text(encoding="utf-8"))
    if d["version"] != ver:
        sys.exit("release_sizes: docs/product_sizes.json has the libraries of %s, not of %s" % (d["version"], ver))
    for p in ("commonssl", "tinyssl"):
        with get(f"https://api.github.com/repos/{REPO}/releases/tags/{p}-v{ver}") as r:
            found = json.load(r)["assets"]
        assets = {a["name"]: a["size"] for a in found}
        for a in found:  # the unpacked library of each platform (small archives)
            if a["name"].startswith(f"{p}-{ver}-") and a["name"].endswith(".tar.gz"):
                d[p]["library"][a["name"][len(f"{p}-{ver}-"):-len(".tar.gz")]] = library(a["browser_download_url"])
        d[p]["packages"] = product(p, ver, assets, debs)
        d[p]["archives"] = {n: s for n, s in sorted(assets.items()) if n.startswith(f"{p}-{ver}-") and n.endswith(".tar.gz")}
        d[p]["total"] = [len(assets), sum(assets.values())]
    PRODUCTS.write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8", newline="\n")


def library(url):
    with get(url) as r, tarfile.open(fileobj=r, mode="r|gz") as tar:
        return max((m.size for m in tar if m.name.endswith(LIBRARY)), default=0)


def main():
    ver = release_info.load()[0]
    with get(f"https://api.github.com/repos/{REPO}/releases/tags/v{ver}") as r:
        assets = {a["name"]: a for a in json.load(r)["assets"]}
    old = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    lib = old.get("library", {}) if old.get("version") == ver else {}
    files = {n: assets[n]["size"] for n in sorted(assets) if n.endswith(".tar.gz")}
    files["nextssl-lua-%s.tar.gz" % ver]  # a release without the Lua archive is incomplete: KeyError
    if "--library" in sys.argv:
        skip = ("copyleft", "wasm-algos", "lua")
        lib = {n: library(assets[n]["browser_download_url"]) for n in files if not any(s in n for s in skip)}
    pkgs = packages(ver)
    pkgs["apt"] = assets["nextssl_%s_amd64.deb" % ver]["size"]  # the apt repository is part of the release
    OUT.write_text(json.dumps({"version": ver, "archives": files, "library": lib, "packages": pkgs,
                               "total": [len(assets), sum(a["size"] for a in assets.values())]}, indent=1)
                   + "\n", encoding="utf-8", newline="\n")
    products(ver, assets)
    print("release_sizes: %s, %d archives, %d libraries" % (ver, len(files), len(lib)))


if __name__ == "__main__":
    main()
