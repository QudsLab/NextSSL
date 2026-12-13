#!/usr/bin/env python3
"""Write docs/release_sizes.json: the size of every file of a release and of every package on its registry.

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
    OUT.write_text(json.dumps({"version": ver, "archives": files, "library": lib, "packages": pkgs}, indent=1)
                   + "\n", encoding="utf-8", newline="\n")
    print("release_sizes: %s, %d archives, %d libraries" % (ver, len(files), len(lib)))


if __name__ == "__main__":
    main()
