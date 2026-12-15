#!/usr/bin/env python3
"""Install data for README.md and docs/install/<lang>.md (written by tools/readme_build.py, never by hand).

One row per way to install: logos, the NextSSL command and registry badge, and the package names of the two
products. CommonSSL is the library most applications want; NextSSL has every algorithm; TinySSL is the smallest.
CommonSSL and TinySSL packages are not released yet: until then each page says how to use them today (build the
product library with tools/product_build.py and point the NextSSL package at it with NEXTSSL_LIBRARY, which every
binding honours).
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEV = "https://cdn.jsdelivr.net/gh/devicons/devicon@v2.17.0/icons/"


def icon(path, alt, size=40, dark=None):
    img = '<img src="%s%s.svg" width="%d" height="%d" alt="%s" />' % (DEV, path, size, size, alt)
    if dark:
        return '<picture><source media="(prefers-color-scheme: dark)" srcset="%s" />%s</picture>' % (dark, img)
    return img


def shield(kind, label, logo, logo_color, label_color, color):
    return ("https://img.shields.io/%s?label=%s&style=for-the-badge&logo=%s&logoColor=%s&labelColor=%s&color=%s"
            % (kind, label, logo, logo_color, label_color, color))


# key, title, logos [(devicon path, alt, dark src)], NextSSL command (markdown), registry URL, badge URL,
# size key in docs/release_sizes.json, product command template ({p} = commonssl / tinyssl), how to load a library.
LANGS = [
    ("python", "Python", [("python/python-original", "Python", None)],
     "`pip install nextssl`", "https://pypi.org/project/nextssl/",
     shield("pypi/v/nextssl", "PyPI", "python", "FFD43B", "3776AB", "FFD43B"), "pypi", "pip install {p}",
     "import nextssl\nprint(nextssl.hash(\"sha3-256\", b\"abc\").hex())"),
    ("javascript", "JavaScript, TypeScript", [("javascript/javascript-original", "JavaScript", None),
                                              ("typescript/typescript-original", "TypeScript", None)],
     "`npm install nextssl`", "https://www.npmjs.com/package/nextssl",
     shield("npm/v/nextssl", "npm", "npm", "F7DF1E", "323330", "F7DF1E"), "npm", "npm install {p}", None),
    ("deno", "Deno, Bun", [("denojs/denojs-original", "Deno", "https://cdn.simpleicons.org/deno/white"),
                           ("bun/bun-original", "Bun", None)],
     "`deno add jsr:@qudslab/nextssl`", "https://jsr.io/@qudslab/nextssl",
     shield("jsr/v/@qudslab/nextssl", "JSR", "jsr", "F7DF1E", "083344", "F7DF1E"), "jsr", "deno add jsr:@qudslab/{p}",
     None),
    ("go", "Go", [("go/go-original-wordmark", "Go", None)],
     "`go get github.com/QudsLab/NextSSL/bindings/go`", "https://pkg.go.dev/github.com/QudsLab/NextSSL/bindings/go",
     shield("github/v/release/QudsLab/NextSSL", "module", "go", "white", "00758D", "00ADD8"), "go", None, None),
    ("rust", "Rust", [("rust/rust-original", "Rust", "https://cdn.simpleicons.org/rust/CE412B")],
     "`cargo add nextssl`", "https://crates.io/crates/nextssl",
     shield("crates/v/nextssl", "crates.io", "rust", "white", "2B2B2B", "CE412B"), "crates", "cargo add {p}", None),
    ("dotnet", "C#, .NET 8+", [("csharp/csharp-original", "C#", None), ("dot-net/dot-net-original", ".NET", None)],
     "`dotnet add package NextSSL`", "https://www.nuget.org/packages/NextSSL",
     shield("nuget/v/NextSSL", "NuGet", "nuget", "white", "512BD4", "68217A"), "nuget", "dotnet add package {P}", None),
    ("java", "Java, Kotlin (JVM 22+)", [("java/java-original", "Java", None), ("kotlin/kotlin-original", "Kotlin", None)],
     "`io.github.qudslab:nextssl`", "https://central.sonatype.com/artifact/io.github.qudslab/nextssl",
     shield("maven-central/v/io.github.qudslab/nextssl", "Maven%20Central", "openjdk", "white", "4E7896", "F58219"),
     "maven", "io.github.qudslab:{p}", None),
    ("php", "PHP", [("php/php-original", "PHP", None)],
     "`composer require qudslab/nextssl`", "https://packagist.org/packages/qudslab/nextssl",
     shield("packagist/v/qudslab/nextssl", "Packagist", "php", "white", "4F5B93", "777BB4"), "packagist",
     "composer require qudslab/{p}", None),
    ("dart", "Dart", [("dart/dart-original", "Dart", None)],
     "`dart pub add nextssl`", "https://pub.dev/packages/nextssl",
     shield("pub/v/nextssl", "pub.dev", "dart", "40C4FF", "01579B", "29B6F6"), "pub", "dart pub add {p}", None),
    ("ruby", "Ruby", [("ruby/ruby-original", "Ruby", None)],
     "`gem install nextssl`", "https://rubygems.org/gems/nextssl",
     shield("gem/v/nextssl", "RubyGems", "rubygems", "white", "701516", "CC342D"), "rubygems", "gem install {p}", None),
    ("elixir", "Elixir (Linux, macOS)", [("elixir/elixir-original", "Elixir", None)],
     "`{:nextssl, \"~> {version}\"}` in `mix.exs`", "https://hex.pm/packages/nextssl",
     shield("hexpm/v/nextssl", "Hex", "elixir", "white", "4B275F", "9A6FC0"), "hex", "{{:{p}, \"~> 0.1\"}}", None),
    ("lua", "Lua", [("lua/lua-original", "Lua", None)],
     "`luarocks install nextssl`", "https://luarocks.org/modules/0xahmadyousuf/nextssl",
     shield("luarocks/v/0xahmadyousuf/nextssl", "LuaRocks", "lua", "white", "000080", "4A6FD4"), "luarocks",
     "luarocks install {p}", None),
    ("apt", "Debian, Ubuntu (x64, arm64)", [("debian/debian-original", "Debian", None),
                                             ("ubuntu/ubuntu-original", "Ubuntu", None)],
     "`sudo apt install nextssl` after [adding the repository](../../README.md#apt)", "../../README.md#apt",
     shield("github/v/release/QudsLab/NextSSL", "apt", "debian", "white", "A81D33", "D70A53"), "apt",
     "sudo apt install {p}", None),
    ("c", "C, C++, anything else", [("c/c-original", "C", None), ("cplusplus/cplusplus-original", "C++", None)],
     "[release archive](../../README.md#release-files) with the library and `nextssl.h`",
     "https://github.com/QudsLab/NextSSL/releases/latest",
     shield("github/v/release/QudsLab/NextSSL", "GitHub", "cplusplus", "white", "00427E", "659AD2"), None, None, None),
]

WASM = {"javascript", "deno"}  # one WebAssembly module per algorithm, no native library
LINK = {"c", "apt"}  # linked directly, no NextSSL package in between

PRODUCTS = [("commonssl", "CommonSSL", "assets/commonssl_logo.svg"),
            ("nextssl", "NextSSL", "assets/nextssl_logo.svg"),
            ("tinyssl", "TinySSL", "assets/tinyssl_logo.svg")]


def load(rel):
    with open(os.path.join(ROOT, *rel.split("/")), encoding="utf-8") as f:
        return json.load(f)


def logos(row, size=40):
    return " ".join(icon(p, alt, size, dark) for p, alt, dark in row[2])


def logo_row():
    """README: one linked logo per install page."""
    out = []
    for row in LANGS:
        p, alt, dark = row[2][0]
        out.append('<a href="docs/install/%s.md" title="%s">%s</a>' % (row[0], row[1], icon(p, alt, 44, dark)))
    return '<p align="center">\n  ' + "\n  ".join(out) + "\n</p>"


def size_table(size_fn):
    """Package and library sizes of the three products (header: the three logos)."""
    rel = load("docs/release_sizes.json")
    prod = load("docs/product_sizes.json")
    head = ('| | <img src="assets/nextssl_logo.svg" width="28" alt="NextSSL" /><br>NextSSL '
            '| <img src="assets/commonssl_logo.svg" width="28" alt="CommonSSL" /><br>CommonSSL '
            '| <img src="assets/tinyssl_logo.svg" width="28" alt="TinySSL" /><br>TinySSL |')
    out = [head, "|---|---:|---:|---:|"]
    plat = prod["platform"]
    nlib = rel["library"].get("nextssl-%s-%s.tar.gz" % (rel["version"], plat))
    cells = [size_fn(nlib) if nlib else "-"]
    for p in ("commonssl", "tinyssl"):
        b = prod.get(p, {}).get("library")
        cells.append(size_fn(b) if b else "-")
    names = {"windows-x64": "Windows x64", "linux-x64": "Linux x64"}
    out.append("| **Native library**, %s (unpacked) | %s |" % (names.get(plat, plat), " | ".join(cells)))
    out.append("| *Packages (each downloads its library on first use; CommonSSL and TinySSL: first release pending)* | | | |")
    pk = dict(rel["packages"])
    pk["luarocks"] = rel["archives"].get("nextssl-lua-%s.tar.gz" % rel["version"])
    for row in LANGS:
        if row[6] and pk.get(row[6]):
            out.append("| %s %s | %s | — | — |"
                       % (logos(row, 20), row[1], size_fn(pk[row[6]])))
    return "\n".join(out)


def speed_table(rows, limit=None):
    out = ["| Algorithm | Operation | NextSSL | OpenSSL | NextSSL / OpenSSL |", "|---|---|---:|---:|---:|"]
    for r in rows[:limit] if limit else rows:
        out.append("| %s | %s | %.1f %s | %.1f %s | **%.2fx** |" % (
            r["id"], r["op"], r["nextssl"], r["unit"], r["openssl"], r["unit"], r["ratio"]))
    return "\n".join(out)


def page(row, version):
    key, title = row[0], row[1]
    cmd = row[3].replace("{version}", version)
    out = ["# Install: %s" % title, "",
           "<!-- generated by tools/readme_build.py from tools/install_data.py; do not edit by hand -->", "",
           '<p>%s</p>' % logos(row, 48), "",
           "Three libraries share one C ABI (`nextssl.h`) and the same packages: **CommonSSL** (the standard, "
           "post-quantum algorithms most applications need, and TLS 1.3), **NextSSL** (every algorithm in the "
           "archive) and **TinySSL** (the smallest, strict set). [Which one?](../../README.md#which-library)", ""]
    prod_cmd = row[7]
    for p, name, logo in PRODUCTS:
        out += ['## <img src="../../%s" width="28" alt="" /> %s' % (logo, name), ""]
        if p == "nextssl":
            out += ["%s  " % cmd, "[![%s](%s)](%s)" % (title, row[5], row[4]), ""]
            continue
        if prod_cmd:
            c = prod_cmd.replace("{p}", p).replace("{P}", name)
            out += ["`%s` (first release pending)." % c, ""]
        else:
            out += ["First release pending.", ""]
        if key in WASM:
            out += ["Use it today: the NextSSL package loads one WebAssembly module per algorithm, so an app that "
                    "imports only the [%s algorithms](../../profiles/%s.toml) ships only those. TLS 1.3 is in the "
                    "native library (C ABI), not in the WebAssembly modules yet." % (name, p), ""]
            continue
        out += ["Use it today: build the %s library from a clone of this repository:" % name, "",
                "```sh", "python tools/product_build.py %s" % p, "```", ""]
        if key in LINK:
            out += ["It writes `target/products/dist/%s/<platform>/` with `lib/` (shared and static library) and "
                    "`include/nextssl.h`, the same header as NextSSL: `cc app.c -L<that lib> -l%s`." % (p, p), ""]
        else:
            out += ["Then point the NextSSL package at it (every NextSSL package honours `NEXTSSL_LIBRARY`):", "",
                    "```sh", "export NEXTSSL_LIBRARY=$PWD/target/products/dist/%s/<platform>/lib/<library file>" % p,
                    "```", ""]
        out += ["Algorithms outside the %s set return `NEXTSSL_ERR_UNKNOWN_ALGORITHM`." % name, ""]
    if row[8]:
        out += ["## Quick start", "", "```%s" % key, row[8], "```", ""]
    out += ["TLS 1.3 with CommonSSL / TinySSL: [C ABI, TLS section](../bindings/c-abi.md#tls-13).", ""]
    return "\n".join(out)


def pages(version):
    return {"docs/install/%s.md" % row[0]: page(row, version) for row in LANGS}
