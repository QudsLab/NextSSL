#!/usr/bin/env python3
"""Install data for README.md and docs/install/<lang>.md (written by tools/readme_build.py, never by hand).

One row per way to install: logos, the NextSSL command and registry badge, and the package names of the two
products. CommonSSL is the library most applications want; NextSSL has every algorithm; TinySSL is the smallest.
CommonSSL and TinySSL have a package of their own for every language (RELEASED: the library is inside the package, made by
tools/product_lang.py) and release archives. `python tools/version_check.py --live` shows what each registry serves.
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
     shield("github/v/release/QudsLab/NextSSL", "module", "go", "white", "00758D", "00ADD8"), "go",
     "go get github.com/QudsLab/NextSSL/{p}", None),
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
     shield("hexpm/v/nextssl", "Hex", "elixir", "white", "4B275F", "9A6FC0"), "hex", "{:{p}, \"~> {version}\"}", None),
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

COLUMNS = [PRODUCTS[1], PRODUCTS[0], PRODUCTS[2]]  # NextSSL first, as in the size table
# languages with CommonSSL and TinySSL packages on their registry: registry URL and badge URL of the product
# ({p} = commonssl / tinyssl, {P} = CommonSSL / TinySSL) and where the library is
RELEASED = {
    "python": ("https://pypi.org/project/{p}/", shield("pypi/v/{p}", "PyPI", "python", "FFD43B", "3776AB", "FFD43B"),
               "the library is inside the wheel"),
    "dotnet": ("https://www.nuget.org/packages/{P}", shield("nuget/v/{P}", "NuGet", "nuget", "white", "512BD4", "68217A"),
               "the libraries of all platforms are inside the package"),
    "java": ("https://central.sonatype.com/artifact/io.github.qudslab/{p}",
             shield("maven-central/v/io.github.qudslab/{p}", "Maven%20Central", "openjdk", "white", "4E7896", "F58219"),
             "the libraries of all platforms are inside the jar"),
    "ruby": ("https://rubygems.org/gems/{p}", shield("gem/v/{p}", "RubyGems", "rubygems", "white", "E9573F", "CC342D"),
             "one gem per platform, the library is inside"),
    "lua": ("https://luarocks.org/modules/0xahmadyousuf/{p}",
            shield("luarocks/v/0xahmadyousuf/{p}", "LuaRocks", "lua", "white", "000080", "4A6FD4"),
            "the libraries of this operating system are installed with the rock"),
    "dart": ("https://pub.dev/packages/{p}", shield("pub/v/{p}", "pub.dev", "dart", "40C4FF", "01579B", "29B6F6"),
             "the libraries of all platforms are inside the package"),
    "javascript": ("https://www.npmjs.com/package/{p}", shield("npm/v/{p}", "npm", "npm", "F7DF1E", "323330", "F7DF1E"),
                   "one WebAssembly module with every algorithm of {P} and TLS 1.3, inside the package"),
    "deno": ("https://jsr.io/@qudslab/{p}", shield("jsr/v/@qudslab/{p}", "JSR", "jsr", "F7DF1E", "083344", "F7DF1E"),
             "one WebAssembly module with every algorithm of {P} and TLS 1.3, inside the package"),
    "go": ("https://pkg.go.dev/github.com/QudsLab/NextSSL/{p}",
           shield("github/v/release/QudsLab/NextSSL", "module", "go", "white", "00758D", "00ADD8"),
           "the libraries are inside the module; a program embeds the one of its platform"),
    "rust": ("https://crates.io/crates/{p}", shield("crates/v/{p}", "crates.io", "rust", "white", "2B2B2B", "CE412B"),
             "the library comes with the crate of your platform, `{p}-<platform>`"),
    "php": ("https://packagist.org/packages/qudslab/{p}",
            shield("packagist/v/qudslab/{p}", "Packagist", "php", "white", "4F5B93", "777BB4"),
            "the libraries of all platforms are inside the package"),
    "elixir": ("https://hex.pm/packages/{p}", shield("hexpm/v/{p}", "Hex", "elixir", "white", "4B275F", "9A6FC0"),
               "the Linux and macOS libraries are inside the package"),
    "apt": ("../../README.md#apt", shield("github/v/release/QudsLab/NextSSL", "apt", "debian", "white", "A81D33", "D70A53"),
            "after [adding the repository](../../README.md#apt); the header is `/usr/include/{p}/nextssl.h`, "
            "link with `-l{p}`"),
}


def badge(label, message, color, url, logo=""):
    """A shields.io tag that is a link."""
    q = lambda t: t.replace("-", "--").replace("_", "__").replace(" ", "%20").replace("+", "%2B").replace("/", "%2F")
    return "[![%s %s](https://img.shields.io/badge/%s-%s-%s%s)](%s)" % (
        label, message, q(label), q(message), color, "?logo=%s&logoColor=white" % logo if logo else "", url)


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


def install_link(row, size=28, up=""):
    """The first logo of a language, linked to its install page."""
    p, alt, dark = row[2][0]
    return '<a href="%sdocs/install/%s.md" title="%s">%s</a>' % (up, row[0], row[1], icon(p, alt, size, dark))


# the system whose library the size table shows: Windows x64, or Linux x64 where the package has no Windows
SYSTEM = {"elixir": "linux-x64", "apt": "linux-x64"}
SYSTEM_ICON = {"windows-x64": ("windows11/windows11-original", "Windows x64"), "linux-x64": ("linux/linux-original", "Linux x64")}


def size_table(size_fn):
    """One row per language (its logo); per library two columns: the package, and the binary it runs on one system."""
    rel = load("docs/release_sizes.json")
    prod = load("docs/product_sizes.json")
    base = "https://github.com/QudsLab/NextSSL/releases/"
    head = "".join('<th colspan="2"><a href="#which-library"><img src="%s" width="28" alt="" /></a><br>%s</th>' % (logo, name)
                   for p, name, logo in COLUMNS)
    out = ['<table align="center">', "<tr><th></th>%s</tr>" % head, "<tr><th></th>%s</tr>" % ("<th>package</th><th>binary</th>" * 3)]
    pk = dict(rel["packages"])
    pk["luarocks"] = rel["archives"].get("nextssl-lua-%s.tar.gz" % rel["version"])
    for row in LANGS:
        plat = SYSTEM.get(row[0], "windows-x64")
        mark = icon(*SYSTEM_ICON[plat], 16)
        cells = []
        for p, _, _ in COLUMNS:
            ver = rel["version"] if p == "nextssl" else prod["version"]
            pack = pk.get(row[6]) if p == "nextssl" else prod[p]["packages"].get(row[6])
            cells.append(size_fn(pack) if pack else "-")
            if row[0] in WASM and p != "nextssl":
                cells.append("%s %s" % (icon("wasm/wasm-original", "WebAssembly", 16), size_fn(prod[p]["library"]["wasm"])))
                continue
            if row[0] in WASM:
                cells.append('<a href="%sdownload/v%s/nextssl-%s-wasm-algos.tar.gz">%s one module<br>per algorithm</a>' % (
                    base, rel["version"], rel["version"], icon("wasm/wasm-original", "WebAssembly", 16)))
                continue
            name = "%s-%s-%s.tar.gz" % (p, ver, plat)
            n = rel["library"][name] if p == "nextssl" else prod[p]["library"][plat]
            tag = ("v%s" if p == "nextssl" else p + "-v%s") % ver
            cells.append('<a href="%sdownload/%s/%s">%s %s</a>' % (base, tag, name, mark, size_fn(n)))
        out.append("<tr><td>%s</td>%s</tr>" % (install_link(row), "".join('<td align="right">%s</td>' % c for c in cells)))
    return "\n".join(out + ["</table>"])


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
           '<p><a href="%s">%s</a></p>' % (row[4], logos(row, 48)), "",
           "Three libraries share one C ABI (`nextssl.h`) and the same packages: **CommonSSL** (the standard, "
           "post-quantum algorithms most applications need, and TLS 1.3), **NextSSL** (every algorithm in the "
           "archive) and **TinySSL** (the smallest, strict set). [Which one?](../../README.md#which-library)", ""]
    prod_cmd = row[7]
    products = load("docs/product_sizes.json")["version"]  # the released one
    for p, name, logo in PRODUCTS:
        out += ['## <a href="../../README.md#which-library"><img src="../../%s" width="28" alt="" /></a> %s' % (logo, name), ""]
        if p == "nextssl":
            out += ["%s  " % cmd, "[![%s](%s)](%s)" % (title, row[5], row[4]), ""]
            continue
        tag = "%s-v%s" % (p, products)
        rel_url = "https://github.com/QudsLab/NextSSL/releases/tag/" + tag
        if key in RELEASED:
            c, url, img, where = (t.replace("{p}", p).replace("{P}", name).replace("{version}", products) for t in (prod_cmd, *RELEASED[key]))
            out += ["`%s` (%s)  " % (c, where), "[![%s %s](%s)](%s)" % (name, products, img, url), "",
                    "Algorithms outside the %s set return `NEXTSSL_ERR_UNKNOWN_ALGORITHM`." % name, ""]
            continue
        out += ["Download the archive of your platform (shared and static library, `nextssl.h`, licenses):", "",
                badge(name, products, "2ea043", rel_url, "github"), ""]
        if key in LINK:
            out += ["It has `lib/` and `include/nextssl.h`, the same header as NextSSL: "
                    "`cc app.c -L<that lib> -l%s`." % p, ""]
        else:
            out += ["No package of its own in this registry yet. Point the NextSSL package at the library (every "
                    "NextSSL package honours `NEXTSSL_LIBRARY`):", "",
                    "```sh", "export NEXTSSL_LIBRARY=<unpacked archive>/lib/<library file>", "```", ""]
        out += ["Algorithms outside the %s set return `NEXTSSL_ERR_UNKNOWN_ALGORITHM`." % name, ""]
    if row[8]:
        out += ["## Quick start", "", "```%s" % key, row[8], "```", ""]
    out += ["TLS 1.3 with CommonSSL / TinySSL: [C ABI, TLS section](../bindings/c-abi.md#tls-13).", ""]
    return "\n".join(out)


def pages(version):
    return {"docs/install/%s.md" % row[0]: page(row, version) for row in LANGS}
