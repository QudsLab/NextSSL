#!/usr/bin/env python3
"""The language packages of the products TinySSL and CommonSSL, made from their GitHub release archives.

    python3 tools/product_lang.py DIST OUT      DIST holds <product>-<version>-<platform>.tar.gz of every platform
                                                (the release <product>-v<version>); writes for each product
                                                OUT/nuget/<product>/    a .NET project, ready for `dotnet pack`
                                                OUT/nuget-test/<product>/  a console project that uses the package
                                                OUT/maven/<product>/    a Maven project, ready for `mvn verify`
                                                OUT/gem/<product>/<platform>/  a platform gem, ready for `gem build`
                                                OUT/gem-test/test-<product>.rb   its smoke test
                                                OUT/lua/<product>-lua-<version>/  the LuaRocks source (all libraries)
                                                OUT/lua/<product>-<version>-1.rockspec, OUT/lua/test-<product>.lua
                                                OUT/dart/<product>/     the pub.dev package
                                                OUT/go/<product>/       the Go module (tag <product>/v<version>)
                                                OUT/crates/<product>/   a cargo workspace: <product> and one crate
                                                                        per platform with its library
                                                OUT/php/<product>/      the Composer package
                                                OUT/hex/<product>/      the Hex package (Linux, macOS)
                                                OUT/npm/<product>/, OUT/jsr/<product>/  the JavaScript packages

A third argument --only=dart,php makes only those packages (nuget maven gem lua dart go crates php hex js).
DIST also holds <product>-<version>.wasm (tools/product_wasm.sh) for the JavaScript packages. Every version number comes
from crates/nextssl-ffi/Cargo.toml (tools/release_info.py); tools/version_check.py compares all of them.

The code is the NextSSL binding of the language (bindings/<language>) under the product's name. The
difference is where the native library comes from: it is inside the package, byte-identical to the one in the release
archive, and nothing is downloaded.
"""
import base64
import json
import pathlib
import re
import shutil
import sys
import tarfile

import wasm_algos
from product_pkg import LIBNAMES, PRODUCTS, ROOT, WHEEL_TAGS, version

REPO = 'https://github.com/QudsLab/NextSSL'
RIDS = {'linux-x64': 'linux-x64', 'linux-arm64': 'linux-arm64', 'windows-x64': 'win-x64', 'windows-arm64': 'win-arm64',
        'macos-arm64': 'osx-arm64'}
EARLY = ('> **Early development. Not for production.** No external audit, nothing is FIPS validated, the API may '
         'change.\n')


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode('utf-8'))


def read(rel):
    return (ROOT / rel).read_text(encoding='utf-8')


def swap(text, *pairs):
    """Replaces every pair; a text that is not there is an error, so a changed binding is noticed."""
    for old, new in pairs:
        if old not in text:
            sys.exit(f'product_lang: {old!r} not found in the binding')
        text = text.replace(old, new)
    return text


# what the Linux libraries need (objdump -T: GLIBC_2.34; CommonSSL also GLIBCXX_3.4.31), see tools/apt_repo.sh
LINUX = {'tinyssl': 'glibc 2.34 or newer, e.g. Ubuntu 22.04, Debian 12',
         'commonssl': 'glibc 2.34 and the libstdc++ of GCC 13 or newer, e.g. Ubuntu 24.04, Debian 13'}


def libraries(dist, product, ver):
    """platform -> library bytes, and the license files, from the release archives of one product."""
    libs, lic = {}, {}
    for platform in WHEEL_TAGS:
        arch = dist / f'{product}-{ver}-{platform}.tar.gz'
        if not arch.is_file():
            sys.exit(f'product_lang: {arch} is missing')
        root = f'{product}-{ver}-{platform}/'
        with tarfile.open(arch) as t:
            for m in t.getmembers():
                rel = m.name.removeprefix(root)
                if m.isfile() and rel == 'lib/' + LIBNAMES[platform.split('-')[0]].format(p=product):
                    libs[platform] = (pathlib.PurePosixPath(rel).name, t.extractfile(m).read())
                elif m.isfile() and rel.startswith('licenses/') and '..' not in rel:
                    lic[rel] = t.extractfile(m).read()
        if platform not in libs:
            sys.exit(f'product_lang: {arch.name} holds no library')
    return libs, lic


CS_NATIVE = '''using System.Reflection;
using System.Runtime.InteropServices;

namespace QudsLab.{title};

/// <summary>The native library inside this package (nothing is downloaded).</summary>
public static class Native
{{
    /// <summary>Loads the bundled library; {env}_LIBRARY names a library of your own instead.</summary>
    internal static nint Open()
    {{
        var own = Environment.GetEnvironmentVariable("{env}_LIBRARY");
        return string.IsNullOrEmpty(own)
            ? NativeLibrary.Load("{product}", Assembly.GetExecutingAssembly(), null)
            : NativeLibrary.Load(own);
    }}
}}
'''

CS_TEST = '''using QudsLab.{title};

var h = Convert.ToHexString({cls}.Hash("sha3-512", "abc"u8.ToArray())).ToLowerInvariant();
if (!h.StartsWith("b751850b1a57168a5693cd924b6b096e")) throw new Exception("sha3-512: " + h);
var kp = {cls}.Call("kem_keygen", "ml-kem-1024", null);
var enc = {cls}.Call("kem_encaps", "ml-kem-1024", null, kp[0]);
var dec = {cls}.Call("kem_decaps", "ml-kem-1024", null, kp[1], enc[0]);
if (!((byte[])dec[0]).SequenceEqual((byte[])enc[1])) throw new Exception("ml-kem-1024: shared secrets differ");
try {{ {cls}.Hash("no-such-algorithm", []); throw new Exception("unknown algorithm accepted"); }} catch ({cls}Exception) {{ }}
if ({cls}.Version != "{ver}") throw new Exception("version " + {cls}.Version);
Console.WriteLine($"{title} {{{cls}.Version}} for .NET ok: {{{cls}.Algorithms().Count}} algorithms");
'''


def nuget(out, product, ver, libs, lic):
    title, _, summary = PRODUCTS[product]
    cls = title.replace('SSL', 'Ssl')
    d = out / 'nuget' / product
    src = ROOT / 'bindings/dotnet/NextSSL'
    abi = json.loads((src / 'abi.json').read_text(encoding='utf-8'))
    abi['version'], abi['release_url'] = ver, f'{REPO}/releases/download/{product}-v{ver}'
    put(d / 'abi.json', json.dumps(abi, indent=1) + '\n')
    put(d / 'Invoke.cs', swap(read('bindings/dotnet/NextSSL/Invoke.cs'), ('QudsLab.NextSSL', f'QudsLab.{title}')))
    code = swap(read('bindings/dotnet/NextSSL/Nextssl.cs'),
                ('QudsLab.NextSSL', f'QudsLab.{title}'),
                ('Nextssl(string path) { handle = NativeLibrary.Load(path); }', 'Nextssl() { handle = Native.Open(); }'),
                ('if (withCopyleft) return copyleft ??= new Nextssl(Native.LibraryPath(true));',
                 f'if (withCopyleft) throw new NotSupportedException("{title} holds no copyleft algorithms");'),
                ('new Nextssl(Native.LibraryPath(false))', 'new Nextssl()'),
                ('static Nextssl? main, copyleft;', 'static Nextssl? main;'),
                ('(copyleft: the one that also holds the GPL/LGPL algorithms)',
                 f'({title} holds no copyleft algorithms, so asking for them is an error)'),
                ('NextSSL (Next Superset Security Library)', summary))
    put(d / f'{cls}.cs', re.sub(r'\bNextssl(?=\b|Exception)', cls, code))
    put(d / 'Native.cs', CS_NATIVE.format(title=title, product=product, env=product.upper()))
    items = ''
    for platform, (name, data) in libs.items():
        put(d / 'runtimes' / RIDS[platform] / 'native' / name, data)
    for k, v in lic.items():
        put(d / k, v)
    for pat in ('runtimes', 'licenses'):
        items += f'    <None Include="{pat}/**" Pack="true" PackagePath="{pat}/" />\n'
    proj = swap(read('bindings/dotnet/NextSSL/NextSSL.csproj'),
                ('<RootNamespace>QudsLab.NextSSL<', f'<RootNamespace>QudsLab.{title}<'),
                ('<PackageId>NextSSL<', f'<PackageId>{title}<'),
                ('../README.md', 'README.md'),
                ('  </ItemGroup>\n</Project>', items + '  </ItemGroup>\n</Project>'))
    proj = re.sub(r'<Description>.*?</Description>',
                  f'<Version>{ver}</Version>\n    <Description>{summary}. The native library for Linux, Windows and '
                  'macOS is inside the package; nothing is downloaded.</Description>', proj)
    put(d / f'{title}.csproj', proj)
    put(d / 'README.md', f'''# {title} for .NET

{summary}, part of [NextSSL]({REPO}).

```
dotnet add package {title}
```

```csharp
using QudsLab.{title};

byte[] digest = {cls}.Hash("sha3-512", "abc"u8.ToArray());
var kp = {cls}.Call("kem_keygen", "ml-kem-1024", null);           // [pk, sk]
var enc = {cls}.Call("kem_encaps", "ml-kem-1024", null, kp[0]);   // [ct, ss]
```

.NET 8+. Linux x64/arm64 ({LINUX[product]}), Windows x64/arm64, macOS arm64. The native library is inside the package,
byte-identical to the one in the GitHub release `{product}-v{ver}`; `{product.upper()}_LIBRARY` points to one of your own.
Every C function `nextssl_<name>` of the [C ABI]({REPO}/blob/main/docs/bindings/c-abi.md) is `{cls}.Call("<name>", ...)`.

{EARLY}''')
    t = out / 'nuget-test' / product
    put(t / 'Program.cs', CS_TEST.format(title=title, cls=cls, ver=ver))
    put(t / f'{product}-test.csproj', f'''<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="{title}" Version="[{ver}]" />
  </ItemGroup>
</Project>
''')


JAVA_NATIVE = '''package io.github.qudslab.{product};

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.Locale;

/**
 * The native library inside this jar. The system loader needs a file, so it is copied to a directory of the user
 * ({env}_CACHE overrides it) and compared with the jar byte by byte at every start. Nothing is downloaded.
 */
final class NativeFiles {{
    private NativeFiles() {{}}

    private static String platform() {{
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        String cpu = System.getProperty("os.arch").toLowerCase(Locale.ROOT);
        String o = os.startsWith("windows") ? "windows" : os.startsWith("mac") ? "macos" : os.startsWith("linux") ? "linux" : os;
        String c = switch (cpu) {{
            case "amd64", "x86_64" -> "x64";
            case "aarch64", "arm64" -> "arm64";
            default -> cpu;
        }};
        return o + "-" + c;
    }}

    private static Path cacheDir(String platform) {{
        String env = System.getenv("{env}_CACHE");
        if (env != null && !env.isEmpty()) {{
            return Path.of(env);
        }}
        String home = System.getProperty("user.home");
        if (platform.startsWith("windows")) {{
            String local = System.getenv("LOCALAPPDATA");
            return Path.of(local != null ? local : System.getProperty("java.io.tmpdir"), "{product}");
        }}
        if (platform.startsWith("macos")) {{
            return Path.of(home, "Library", "Caches", "{product}");
        }}
        String xdg = System.getenv("XDG_CACHE_HOME");
        return xdg != null && !xdg.isEmpty() ? Path.of(xdg, "{product}") : Path.of(home, ".cache", "{product}");
    }}

    static Path library() throws IOException {{
        String env = System.getenv("{env}_LIBRARY");
        if (env != null && !env.isEmpty()) {{
            return Path.of(env).toAbsolutePath();
        }}
        String platform = platform();
        String lib = platform.startsWith("windows") ? "{product}.dll"
                : platform.startsWith("macos") ? "lib{product}.dylib" : "lib{product}.so";
        byte[] data;
        try (InputStream in = NativeFiles.class.getResourceAsStream("native/" + platform + "/" + lib)) {{
            if (in == null) {{
                throw new UnsupportedOperationException("{product} " + Abi.VERSION + ": no library for " + platform);
            }}
            data = in.readAllBytes();
        }}
        Path dir = cacheDir(platform).resolve(Abi.VERSION).resolve(platform).toAbsolutePath();
        Path file = dir.resolve(lib);
        if (Files.isRegularFile(file) && Arrays.equals(Files.readAllBytes(file), data)) {{
            return file;
        }}
        Files.createDirectories(dir);
        Path tmp = Files.createTempFile(dir, "lib", ".part");
        try {{
            Files.write(tmp, data);
            try {{
                Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            }} catch (AtomicMoveNotSupportedException e) {{
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }}
        }} finally {{
            Files.deleteIfExists(tmp);
        }}
        return file;
    }}
}}
'''

JAVA_TEST = '''import io.github.qudslab.{product}.{title};
import io.github.qudslab.{product}.{title}Exception;
import java.util.Arrays;
import java.util.HexFormat;

/** java -cp {product}.jar Smoke.java */
public final class Smoke {{
    static void check(boolean ok, String what) {{
        if (!ok) {{
            throw new AssertionError(what);
        }}
    }}

    public static void main(String[] a) {{
        {title} n = {title}.load();
        check(HexFormat.of().formatHex(n.hash("sha3-512", "abc".getBytes())).startsWith("b751850b1a57168a5693cd924b6b096e"), "sha3-512");
        var keys = n.call("kem_keygen", "ml-kem-1024", null);
        var enc = n.call("kem_encaps", "ml-kem-1024", null, keys.get(0));
        var dec = n.call("kem_decaps", "ml-kem-1024", null, keys.get(1), enc.get(0));
        check(Arrays.equals((byte[]) enc.get(1), (byte[]) dec.get(0)), "ml-kem-1024");
        try {{
            n.hash("no-such-algorithm", new byte[0]);
            check(false, "no error");
        }} catch ({title}Exception e) {{
            check(e.code() != 0, "code");
        }}
        check({title}.version().equals("{ver}"), "version");
        System.out.println("{title} " + {title}.version() + " for Java ok: "
                + (n.algorithmsJson(null).split("\\"id\\"").length - 1) + " algorithms");
    }}
}}
'''


def java_rename(text, product, title):
    return text.replace('io.github.qudslab.nextssl', f'io.github.qudslab.{product}').replace('NextSSL', title)


def maven(out, product, ver, libs, lic):
    title, _, summary = PRODUCTS[product]
    d = out / 'maven' / product
    pkg = 'io/github/qudslab/nextssl'
    src, dst = f'bindings/java/src/main/java/{pkg}', f'src/main/java/io/github/qudslab/{product}'
    res = f'src/main/resources/io/github/qudslab/{product}'
    main = read(f'{src}/NextSSL.java')
    # the two instances (main, copyleft) become one
    main = swap(main,
                ('    private static NextSSL copyleft;\n', ''),
                ('private NextSSL(boolean withCopyleft)', 'private NextSSL()'),
                ('NativeFiles.library(withCopyleft)', 'NativeFiles.library()'),
                ('main = open(false);', 'main = open();'),
                ('private static NextSSL open(boolean withCopyleft)', 'private static NextSSL open()'),
                ('new NextSSL(withCopyleft)', 'new NextSSL()'),
                ('The main library (downloaded from the GitHub release and checked against SHA256SUMS on first use).',
                 'The native library inside this jar.'),
                ('NextSSL (Next Superset Security Library): an open, programmable archive of cryptographic algorithms, '
                 'post-quantum\n * first.', f'{summary}.'))
    main, n = re.subn(r'    /\*\*\n     \* The library that also holds the GPL/LGPL algorithms\..*?\n    }\n\n', '', main,
                      flags=re.S)
    if n != 1:
        sys.exit('product_lang: loadCopyleft not found in NextSSL.java')
    put(d / dst / f'{title}.java', java_rename(main, product, title))
    for f in ('Abi', 'NextSSLException'):
        put(d / dst / f'{java_rename(f, product, title)}.java', java_rename(read(f'{src}/{f}.java'), product, title))
    put(d / dst / 'NativeFiles.java', JAVA_NATIVE.format(product=product, env=product.upper()))
    abi = read(f'bindings/java/src/main/resources/{pkg}/abi.txt')
    abi = re.sub(r'(?m)^version .*$', f'version {ver}', abi)
    put(d / res / 'abi.txt', re.sub(r'(?m)^release_url .*$', f'release_url {REPO}/releases/download/{product}-v{ver}', abi))
    for platform, (name, data) in libs.items():
        put(d / res / 'native' / platform / name, data)
    for k, v in lic.items():
        put(d / 'src/main/resources/META-INF' / k, v)
    put(d / 'src/main/resources/META-INF/LICENSE', (ROOT / 'LICENSE').read_bytes())
    pom = swap(read('bindings/java/pom.xml'),
               ('<artifactId>nextssl</artifactId>', f'<artifactId>{product}</artifactId>'),
               ('<name>NextSSL</name>', f'<name>{title}</name>'),
               ('io.github.qudslab.nextssl', f'io.github.qudslab.{product}'))
    pom, n = re.subn(rf'(<artifactId>{product}</artifactId>\s*<version>)[^<]*', rf'\g<1>{ver}', pom)
    pom, k = re.subn(r'<description>.*?</description>',
                     f'<description>{summary}. The native library is inside the jar.</description>', pom)
    if (n, k) != (1, 1):
        sys.exit('product_lang: version or description not found in pom.xml')
    put(d / 'pom.xml', pom)
    put(d / 'Smoke.java', JAVA_TEST.format(product=product, title=title, ver=ver))


# RubyGems platform of each release platform: one gem per platform, each with its own library.
GEM_PLATFORMS = {'linux-x64': 'x86_64-linux', 'linux-arm64': 'aarch64-linux', 'windows-x64': 'x64-mingw-ucrt',
                 'windows-arm64': 'aarch64-mingw-ucrt', 'macos-arm64': 'arm64-darwin'}

RUBY_LIBRARY = '''    # Path of the native library inside this gem ({env}_LIBRARY names a library of your own instead).
    def library_path(copyleft: false)
      raise ArgumentError, '{title} has no GPL/LGPL library' if copyleft

      env = ENV['{env}_LIBRARY'].to_s
      return env unless env.empty?

      File.join(__dir__, '{product}', 'native', '{lib}')
    end
'''

RUBY_TEST = '''# Smoke test of the installed gem: ruby test-{product}.rb
require '{product}'
h = {title}.digest('sha3-512', 'abc').unpack1('H*')
abort "sha3-512: #{{h}}" unless h.start_with?('b751850b1a57168a5693cd924b6b096e')
pk, sk = {title}.call('kem_keygen', 'ml-kem-1024', nil)
ct, ss = {title}.call('kem_encaps', 'ml-kem-1024', nil, pk)
abort 'ml-kem-1024: differ' unless {title}.call('kem_decaps', 'ml-kem-1024', nil, sk, ct) == [ss] && ss.bytesize == 32
begin
  {title}.digest('no-such-algorithm', '')
  abort 'no error'
rescue {title}::Error => e
  abort "code: #{{e.message}}" if e.code.zero?
end
abort "version #{{{title}::VERSION}}" unless {title}::VERSION == '{ver}'
abort 'library is not the bundled one' unless {title}.library_path.include?(File.join('{product}', 'native'))
puts "{title} #{{{title}::VERSION}} for Ruby ok: #{{{title}.algorithms.size}} algorithms"
'''


def gem(out, product, ver, libs, lic):
    """One platform gem per release platform: the Ruby binding under the product's name, the library inside."""
    title, _, summary = PRODUCTS[product]
    code = read('bindings/ruby/lib/nextssl.rb')
    code = swap(code,
                ("# NextSSL (Next Superset Security Library) for Ruby: an open, programmable archive of cryptographic "
                 "algorithms,\n# post-quantum first.", f"# {summary} (Ruby).\n# The native library is inside this gem."),
                ("File.join(__dir__, 'nextssl', 'abi.txt')", f"File.join(__dir__, '{product}', 'abi.txt')"),
                ("    # Calls nextssl_<name> of the library that also holds the GPL/LGPL algorithms.\n"
                 "    def call_copyleft(name, *args)\n      invoke(true, name.to_s, args)\n    end\n\n", ''))
    code, n = re.subn(r"    # Path of the native library, downloaded and verified on first use.*?\n      File\.join\(dest, lib\)\n    end\n",
                      lambda m: RUBY_LIBRARY.format(title=title, env=product.upper(), product=product, lib='{lib}'),
                      code, flags=re.S)
    if n != 1:
        sys.exit('product_lang: library_path not found in nextssl.rb')
    # the download code is not needed: the library is in the gem
    code, n = re.subn(r"    def http_get\(.*?\n    def library\(copyleft\)", "    def library(copyleft)", code, flags=re.S)
    if n != 1:
        sys.exit('product_lang: download code not found in nextssl.rb')
    for old in ("require 'net/http'\n", "require 'rubygems/package'\n", "require 'stringio'\n", "require 'uri'\n",
                "require 'zlib'\n", "require 'digest'\n"):
        code = swap(code, (old, ''))
    code = code.replace('NextSSL', title)
    abi = read('bindings/ruby/lib/nextssl/abi.txt')
    abi = re.sub(r'(?m)^version .*$', f'version {ver}', abi)
    abi = re.sub(r'(?m)^release_url .*$', f'release_url {REPO}/releases/download/{product}-v{ver}', abi)
    for platform, (name, data) in libs.items():
        d = out / 'gem' / product / platform
        put(d / 'lib' / f'{product}.rb', code.replace('{lib}', name))
        put(d / 'lib' / product / 'abi.txt', abi)
        put(d / 'lib' / product / 'native' / name, data)
        for k, v in lic.items():
            put(d / k, v)
        put(d / 'LICENSE', (ROOT / 'LICENSE').read_bytes())
        put(d / 'README.md', f'# {title}\n\n{EARLY}\n{summary}. This gem is for `{GEM_PLATFORMS[platform]}` and holds the '
                             f'native library of that platform; nothing is downloaded.\n\nSource and documentation: {REPO}\n')
        put(d / f'{product}.gemspec', f'''Gem::Specification.new do |s|
  s.name = '{product}'
  s.version = '{ver}'
  s.platform = '{GEM_PLATFORMS[platform]}'
  s.summary = '{summary}'
  s.description = 'Calls the NextSSL C ABI of {title} through Fiddle. The native library is inside the gem. ' \\
                  'Early development, not audited.'
  s.authors = ['QudsLab']
  s.license = 'Apache-2.0'
  s.homepage = '{REPO}'
  s.metadata = {{
    'source_code_uri' => '{REPO}',
    'bug_tracker_uri' => '{REPO}/issues',
    'rubygems_mfa_required' => 'true'
  }}
  s.required_ruby_version = '>= 3.0'
  s.files = Dir['lib/**/*', 'licenses/**/*', 'README.md', 'LICENSE']
  s.add_dependency 'fiddle', '~> 1.0'
end
''')
    put(out / 'gem-test' / f'test-{product}.rb', RUBY_TEST.format(product=product, title=title, ver=ver))


LUA_OS = {'linux': 'linux', 'windows': 'windows', 'macos': 'macosx'}  # LuaRocks platform names

LUA_LIBRARY = '''-- Path of the native library installed with this rock ({env}_LIBRARY names a library of your own instead).
-- LuaRocks puts the libraries of this operating system into <lib dir>/{product}/; the lib dir is on package.cpath.
local NATIVE = {native}
function M.library_path(copyleft)
   if copyleft then error("{title} has no GPL/LGPL library", 2) end
   if env "{env}_LIBRARY" then return env "{env}_LIBRARY" end
   local file = NATIVE[M.platform_name()]
   for p in package.cpath:gmatch("[^;]+") do
      local c = p:gsub("%?%.%w+$", "{product}" .. sep .. file)
      if c ~= p and exists(c) then return c end
   end
   -- the unpacked source tree (tests): <dir>/{product}/init.lua and <dir>/native/<file>
   local here = debug.getinfo(1, "S").source:match("^@(.*)[/\\\\]{product}[/\\\\]init%.lua$")
   if here and exists(here .. sep .. "native" .. sep .. file) then return here .. sep .. "native" .. sep .. file end
   error("{product}: " .. file .. " not found next to the {product} module (package.cpath)", 0)
end
'''

LUA_TEST = '''-- Smoke test of the installed rock: luajit test-{product}.lua
local n = require "{product}"
local function hex(s) return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end)) end
assert(hex(n.hash("sha3-512", "abc")):sub(1, 32) == "b751850b1a57168a5693cd924b6b096e", "sha3-512")
local pk, sk = n.call("kem_keygen", "ml-kem-1024", nil)
local ct, ss = n.call("kem_encaps", "ml-kem-1024", nil, pk)
assert(n.call("kem_decaps", "ml-kem-1024", nil, sk, ct) == ss and #ss == 32, "ml-kem-1024")
local ok, e = pcall(n.hash, "no-such-algorithm", "")
assert(not ok and type(e) == "table" and e.code ~= 0, "no error")
assert(n.version == "{ver}", "version " .. tostring(n.version))
assert(not n.library_path():find("native", 1, true) or os.getenv("{env}_SOURCE_TREE"), "not the installed library: " .. n.library_path())
local _, count = n.algorithms_json(nil):gsub('"id"', "")
print(("{title} %s for Lua ok: %d algorithms (%s)"):format(n.version, count, n.library_path()))
'''


def lua(out, product, ver, libs, lic):
    """The LuaRocks source of a product: the Lua binding under its name and the libraries of every platform; the rockspec
    installs only those of the operating system it runs on."""
    title, _, summary = PRODUCTS[product]
    code = read('bindings/lua/nextssl/init.lua')
    code = swap(code,
                ("-- NextSSL (Next Superset Security Library) for Lua: an open, programmable archive of cryptographic "
                 "algorithms,\n-- post-quantum first. Needs the LuaJIT FFI, or the `cffi-lua` rock on other Lua versions, "
                 "and the programs\n-- curl and tar for the first-use download.",
                 f"-- {summary} (Lua). The native library comes with the rock.\n-- Needs the LuaJIT FFI, or the "
                 "`cffi-lua` rock on other Lua versions."),
                ('local abi = require "nextssl.abi"', f'local abi = require "{product}.abi"'),
                ('-- Calls nextssl_<name> of the library that also holds the GPL/LGPL algorithms.\n'
                 'function M.call_copyleft(name, ...) return invoke(true, name, ...) end\n', ''))
    native = {plat: f"{name.rsplit('.', 1)[0]}-{plat}.{name.rsplit('.', 1)[1]}" for plat, (name, _) in libs.items()}
    table = '{ ' + ', '.join(f'["{k}"] = "{v}"' for k, v in native.items()) + ' }'
    code, n = re.subn(r'-- Path of the native library, downloaded and verified on first use.*?\nend\n',
                      lambda m: LUA_LIBRARY.format(title=title, env=product.upper(), product=product, native=table),
                      code, flags=re.S)
    if n != 1:
        sys.exit('product_lang: library_path not found in init.lua')
    code, n = re.subn(r'\nlocal function quote\(s\).*?\nlocal function exists\(path\)', '\nlocal function exists(path)',
                      code, flags=re.S)
    k = 0
    if n == 1:
        code, k = re.subn(r'\nlocal function sha256\(path\).*?\nend\n\n-- Path', '\n-- Path', code, flags=re.S)
    if (n, k) not in ((1, 1), (1, 0)):
        sys.exit('product_lang: download helpers not found in init.lua')
    code, n = re.subn(r'\nfunction M\.cache_dir\(\).*?\nend\n', '\n', code, flags=re.S)
    if n != 1:
        sys.exit('product_lang: cache_dir not found in init.lua')
    code = swap(code, ('--   local nextssl = require "nextssl"\n--   local digest = nextssl.hash("sha3-256", "abc")\n'
                       '--   local pk, sk = nextssl.call("kem_keygen", "ml-kem-768", nil)',
                       f'--   local {product} = require "{product}"\n--   local digest = {product}.hash("sha3-512", "abc")\n'
                       f'--   local pk, sk = {product}.call("kem_keygen", "ml-kem-1024", nil)'))
    code = code.replace('"nextssl: ', f'"{product}: ').replace('"nextssl " .. abi.version', f'"{product} " .. abi.version')
    d = out / 'lua' / f'{product}-lua-{ver}'
    put(d / product / 'init.lua', code)
    abi = read('bindings/lua/nextssl/abi.lua')
    abi = swap(abi, (f'version = "{re.search(r"version = \"([^\"]+)\"", abi).group(1)}"', f'version = "{ver}"'))
    abi = re.sub(r'release_url = "[^"]*"', f'release_url = "{REPO}/releases/download/{product}-v{ver}"', abi)
    put(d / product / 'abi.lua', abi)
    for plat, (name, data) in libs.items():
        put(d / 'native' / native[plat], data)
    for key, v in lic.items():
        put(d / key, v)
    put(d / 'LICENSE', (ROOT / 'LICENSE').read_bytes())
    groups = {}
    for plat in libs:
        groups.setdefault(LUA_OS[plat.split('-')[0]], []).append(plat)
    plats = ',\n'.join(
        f'      {os_} = {{ install = {{ lib = {{\n' + ',\n'.join(
            f'         ["{product}.{p.replace("-", "_")}"] = "native/{native[p]}"' for p in ps) + '\n      } } }'
        for os_, ps in groups.items())
    put(out / 'lua' / f'{product}-{ver}-1.rockspec', f'''local release = "{ver}"
rockspec_format = "3.0"
package = "{product}"
version = release .. "-1"
source = {{
   url = "{REPO}/releases/download/{product}-v" .. release .. "/{product}-lua-" .. release .. ".tar.gz",
   dir = "{product}-lua-" .. release,
}}
description = {{
   summary = "{summary}",
   detailed = "Calls the NextSSL C ABI of {title} through the LuaJIT FFI (or the cffi-lua rock on other Lua versions). The native library comes with the rock; nothing is downloaded at run time. Early development, not audited.",
   homepage = "{REPO}",
   issues_url = "{REPO}/issues",
   license = "Apache-2.0",
   labels = {{ "cryptography", "ffi", "security", "tls" }},
}}
dependencies = {{ "lua >= 5.1" }}
build = {{
   type = "builtin",
   modules = {{
      ["{product}"] = "{product}/init.lua",
      ["{product}.abi"] = "{product}/abi.lua",
   }},
   copy_directories = {{ "licenses" }},
   platforms = {{
{plats}
   }},
}}
''')
    put(out / 'lua' / f'test-{product}.lua', LUA_TEST.format(product=product, title=title, ver=ver, env=product.upper()))


DART_NATIVE = """/// Finds the native library that comes with this package ({env}_LIBRARY names a library of your own instead).
library;

import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'abi.g.dart';

const _platforms = {{
{table}
}};

/// Path of the native library.
Future<String> libraryPath(bool copyleft) async {{
  if (copyleft) {{
    throw ArgumentError('{title} has no GPL/LGPL library');
  }}
  final own = Platform.environment['{env}_LIBRARY'];
  if (own != null && own.isNotEmpty) {{
    return own;
  }}
  final name = _platforms[Abi.current()];
  if (name == null) {{
    throw UnsupportedError('{product} $abiVersion: no library for ${{Abi.current()}}');
  }}
  final uri = await Isolate.resolvePackageUri(Uri.parse('package:{product}/src/native/$name'));
  if (uri == null) {{
    throw StateError('{product}: package:{product} cannot be resolved');
  }}
  return uri.toFilePath();
}}
"""

DART_ABI = {'linux-x64': 'Abi.linuxX64', 'linux-arm64': 'Abi.linuxArm64', 'windows-x64': 'Abi.windowsX64',
            'windows-arm64': 'Abi.windowsArm64', 'macos-arm64': 'Abi.macosArm64'}

DART_EXAMPLE = """// Smoke test and example: dart run example/example.dart
import 'dart:convert';
import 'dart:typed_data';

import 'package:{product}/{product}.dart';

String hex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

void check(bool ok, String what) {{
  if (!ok) {{
    throw StateError(what);
  }}
}}

Future<void> main() async {{
  final n = await {cls}.load();
  check(hex(n.hash('sha3-512', utf8.encode('abc'))).startsWith('b751850b1a57168a5693cd924b6b096e'), 'sha3-512');
  final keys = n.call('kem_keygen', ['ml-kem-1024', null]);
  final enc = n.call('kem_encaps', ['ml-kem-1024', null, keys[0]]);
  final dec = n.call('kem_decaps', ['ml-kem-1024', null, keys[1], enc[0]]);
  check(hex(enc[1] as Uint8List) == hex(dec[0] as Uint8List) && (dec[0] as Uint8List).length == 32, 'ml-kem-1024');
  var failed = false;
  try {{
    n.hash('no-such-algorithm', []);
  }} on {cls}Exception catch (e) {{
    failed = e.code != 0;
  }}
  check(failed, 'no error');
  check({cls}.version == '{ver}', 'version');
  print('{title} ${{{cls}.version}} for Dart ok: ${{n.algorithms().length}} algorithms');
}}
"""


def dart(out, product, ver, libs, lic):
    """The pub.dev package of a product: the Dart binding under its name, the libraries of every platform inside."""
    title, _, summary = PRODUCTS[product]
    cls = title.replace('SSL', 'Ssl')
    code = read('bindings/dart/lib/nextssl.dart')
    code = swap(code,
                ('/// NextSSL (Next Superset Security Library) for Dart: an open, programmable archive of cryptographic '
                 'algorithms,\n/// post-quantum first.', f'/// {summary} (Dart).\n/// The native library comes with '
                 'this package.'),
                ('  /// The main library of the release, downloaded and checked on first use. The environment variable\n'
                 '  /// `NEXTSSL_LIBRARY` overrides it, `NEXTSSL_CACHE` moves the cache.\n',
                 f'  /// The library that comes with this package. The environment variable `{product.upper()}_LIBRARY` '
                 'names\n  /// a library of your own instead.\n'),
                ('  static Future<NextSsl>? _copyleft;\n', ''))
    code, n = re.subn(r"\n  /// The library that also holds the GPL/LGPL algorithms\.\n  static Future<NextSsl> loadCopyleft\(\).*?\n      \}\);\n",
                      '\n', code, flags=re.S)
    if n != 1:
        sys.exit('product_lang: loadCopyleft not found in nextssl.dart')
    code = code.replace('NextSsl', cls).replace("'nextssl: ", f"'{product}: ").replace("'nextssl error ", f"'{product} error ")
    code = code.replace("'sha3-256', utf8.encode('abc')", "'sha3-512', utf8.encode('abc')").replace(
        "'ml-kem-768'", "'ml-kem-1024'")
    d = out / 'dart' / product
    put(d / 'lib' / f'{product}.dart', code)
    abi = read('bindings/dart/lib/src/abi.g.dart')
    abi = re.sub(r"const String abiVersion = '[^']*';", f"const String abiVersion = '{ver}';", abi)
    abi = re.sub(r"const String abiReleaseUrl = '[^']*';",
                 f"const String abiReleaseUrl = '{REPO}/releases/download/{product}-v{ver}';", abi)
    put(d / 'lib' / 'src' / 'abi.g.dart', abi)
    native = {plat: f"{name.rsplit('.', 1)[0]}-{plat}.{name.rsplit('.', 1)[1]}" for plat, (name, _) in libs.items()}
    table = '\n'.join(f"  {DART_ABI[k]}: '{v}'," for k, v in native.items())
    put(d / 'lib' / 'src' / 'native.dart', DART_NATIVE.format(env=product.upper(), table=table, title=title,
                                                              product=product))
    for plat, (name, data) in libs.items():
        put(d / 'lib' / 'src' / 'native' / native[plat], data)
    for key, v in lic.items():
        put(d / key, v)
    put(d / 'LICENSE', (ROOT / 'LICENSE').read_bytes())
    put(d / 'analysis_options.yaml', read('bindings/dart/analysis_options.yaml'))
    put(d / 'README.md', f'# {title}\n\n{EARLY}\n{summary}. The native libraries of Linux (x64, arm64), Windows (x64, '
                         f'arm64) and macOS (arm64) are inside this package; nothing is downloaded.\n\n```dart\n'
                         f"import 'package:{product}/{product}.dart';\n\nfinal n = await {cls}.load();\n"
                         f"final digest = n.hash('sha3-512', utf8.encode('abc'));\n```\n\n"
                         f'The licenses of every algorithm are in `licenses/`. Source and documentation: {REPO}\n')
    put(d / 'CHANGELOG.md', f'## {ver}\n\n- {title} {ver}, built from {REPO}/releases/tag/{product}-v{ver}.\n')
    put(d / 'example' / 'example.dart', DART_EXAMPLE.format(product=product, cls=cls, title=title, ver=ver))
    put(d / 'pubspec.yaml', f"""name: {product}
description: "{summary}. Dart FFI binding; the native library comes with the package."
version: {ver}
homepage: {REPO}
repository: {REPO}
issue_tracker: {REPO}/issues
topics: [cryptography, ffi, security, tls]
platforms:
  linux:
  macos:
  windows:
environment:
  sdk: ^3.4.0
dependencies:
  ffi: ^2.1.0
""")


# ---------------------------------------------------------------- Go

GO_PLATFORMS = {'linux-x64': ('linux', 'amd64'), 'linux-arm64': ('linux', 'arm64'), 'windows-x64': ('windows', 'amd64'),
                'windows-arm64': ('windows', 'arm64'), 'macos-arm64': ('darwin', 'arm64')}

GO_NATIVE = '''package {product}

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// CacheDir is where the embedded library is written, because the system loader needs a file ({env}_CACHE overrides it).
func CacheDir() string {{
	if d := os.Getenv("{env}_CACHE"); d != "" {{
		return d
	}}
	if d, err := os.UserCacheDir(); err == nil {{
		return filepath.Join(d, "{product}")
	}}
	return filepath.Join(os.TempDir(), "{product}")
}}

// LibraryPath returns the native library of this module. It is embedded in the program (only the one of the target
// platform) and written to CacheDir; an existing file is compared byte by byte at every start. Nothing is downloaded.
// {env}_LIBRARY names a library of your own instead.
func LibraryPath() (string, error) {{
	if p := os.Getenv("{env}_LIBRARY"); p != "" {{
		return p, nil
	}}
	if len(libData) == 0 {{
		return "", fmt.Errorf("{product} %s: no library for %s/%s", abi.Version, runtime.GOOS, runtime.GOARCH)
	}}
	dir, err := filepath.Abs(filepath.Join(CacheDir(), abi.Version, runtime.GOOS+"-"+runtime.GOARCH))
	if err != nil {{
		return "", err
	}}
	lib := filepath.Join(dir, libFile)
	if have, err := os.ReadFile(lib); err == nil && bytes.Equal(have, libData) {{
		return lib, nil
	}}
	if err := os.MkdirAll(dir, 0o755); err != nil {{
		return "", err
	}}
	tmp, err := os.CreateTemp(dir, "lib-*")
	if err != nil {{
		return "", err
	}}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(libData); err != nil {{
		tmp.Close()
		return "", err
	}}
	if err := tmp.Close(); err != nil {{
		return "", err
	}}
	if err := os.Rename(tmp.Name(), lib); err != nil {{
		// another process may have written it first
		if have, err := os.ReadFile(lib); err == nil && bytes.Equal(have, libData) {{
			return lib, nil
		}}
		return "", err
	}}
	return lib, nil
}}
'''

GO_TEST = '''package {product}

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {{
	h, err := Hash("sha3-512", []byte("abc"))
	if err != nil {{
		t.Fatal(err)
	}}
	if !strings.HasPrefix(hex.EncodeToString(h), "b751850b1a57168a5693cd924b6b096e") {{
		t.Fatalf("sha3-512: %x", h)
	}}
	kp, err := Call("kem_keygen", "ml-kem-1024", nil)
	if err != nil {{
		t.Fatal(err)
	}}
	enc, err := Call("kem_encaps", "ml-kem-1024", nil, kp[0])
	if err != nil {{
		t.Fatal(err)
	}}
	dec, err := Call("kem_decaps", "ml-kem-1024", nil, kp[1], enc[0])
	if err != nil {{
		t.Fatal(err)
	}}
	if !bytes.Equal(dec[0].([]byte), enc[1].([]byte)) {{
		t.Fatal("ml-kem-1024: shared secrets differ")
	}}
	if _, err := Hash("no-such-algorithm", nil); err == nil {{
		t.Fatal("unknown algorithm accepted")
	}}
	if Version() != "{ver}" {{
		t.Fatal("version " + Version())
	}}
	a, err := Algorithms()
	if err != nil || len(a) < 100 {{
		t.Fatalf("algorithms: %d %v", len(a), err)
	}}
	t.Logf("{title} %s for Go ok: %d algorithms", Version(), len(a))
}}
'''


def go(out, product, ver, libs, lic):
    """The Go module github.com/QudsLab/NextSSL/<product>: published as a tag <product>/v<version> on a commit that
    holds this directory (tools/go_product_tag.sh), because a Go module is a directory of a git repository and the
    libraries are not kept in the main branch."""
    title, _, summary = PRODUCTS[product]
    d = out / 'go' / product
    code = read('bindings/go/nextssl.go')
    code = swap(code,
                ('// Package nextssl is the Go binding of NextSSL (Next Superset Security Library): an open, programmable '
                 'archive\n// of cryptographic algorithms, post-quantum first. It loads the NextSSL native library of the '
                 'same release\n// (downloaded once from the GitHub release and checked against its SHA256SUMS) without cgo, '
                 'and calls its C ABI.\n',
                 f'// Package {product} is the Go binding of {summary}.\n// The native library is embedded in the module '
                 '(nothing is downloaded); it is called without cgo.\n'),
                ('"ml-kem-768"', '"ml-kem-1024"'),
                ('	libs  = map[bool]*Library{}\n', '	lib   *Library\n'),
                ('// Load returns the process-wide library (copyleft = the one that also holds the GPL/LGPL algorithms).\n'
                 'func Load(copyleft bool)', '// Load returns the process-wide library.\nfunc Load()'),
                ('	if l := libs[copyleft]; l != nil {\n		return l, nil\n	}\n',
                 '	if lib != nil {\n		return lib, nil\n	}\n'),
                ('LibraryPath(copyleft)', 'LibraryPath()'),
                ('	libs[copyleft] = l\n', '	lib = l\n'),
                ('Load(false)', 'Load()'),
                ('on the main library', 'of the library'), ('of the main library', 'of the library'),
                ('is the NextSSL release this package', f'is the {title} release this package'))
    code = re.sub(r'\bnextssl(?=\.Call|: | error )', product, code)
    put(d / f'{product}.go', swap(code, ('\npackage nextssl\n', f'\npackage {product}\n')))
    abi = json.loads(read('bindings/go/abi.json'))
    abi['version'], abi['release_url'] = ver, f'{REPO}/releases/download/{product}-v{ver}'
    put(d / 'abi.json', json.dumps(abi, indent=1) + '\n')
    for f in ('dlopen_unix.go', 'dlopen_windows.go'):
        put(d / f, swap(read(f'bindings/go/{f}'), ('package nextssl', f'package {product}')))
    put(d / 'native.go', GO_NATIVE.format(product=product, env=product.upper()))
    head = '// Code generated by tools/product_lang.py. DO NOT EDIT.\n\n'
    for platform, (name, data) in libs.items():
        osn, arch = GO_PLATFORMS[platform]
        put(d / 'native' / platform / name, data)
        put(d / f'lib_{osn}_{arch}.go', f'{head}package {product}\n\nimport _ "embed"\n\nconst libFile = "{name}"\n\n'
                                        f'//go:embed native/{platform}/{name}\nvar libData []byte\n')
    others = ' && '.join(f'!({o} && {a})' for o, a in GO_PLATFORMS.values())
    put(d / 'lib_other.go', f'//go:build {others}\n\n{head}package {product}\n\nconst libFile = ""\n\nvar libData []byte\n')
    put(d / f'{product}_test.go', GO_TEST.format(product=product, title=title, ver=ver))
    put(d / 'go.mod', swap(read('bindings/go/go.mod'), ('NextSSL/bindings/go', f'NextSSL/{product}')))
    put(d / 'go.sum', read('bindings/go/go.sum'))
    for k, v in lic.items():
        put(d / k, v)
    put(d / 'LICENSE', (ROOT / 'LICENSE').read_bytes())
    put(d / 'README.md', f'''# {title} for Go

{summary}, part of [NextSSL]({REPO}).

```
go get github.com/QudsLab/NextSSL/{product}@v{ver}
```

```go
import "github.com/QudsLab/NextSSL/{product}"

digest, err := {product}.Hash("sha3-512", []byte("abc"))
kp, err := {product}.Call("kem_keygen", "ml-kem-1024", nil)          // [pk, sk]
enc, err := {product}.Call("kem_encaps", "ml-kem-1024", nil, kp[0])  // [ct, ss]
```

No cgo (Go 1.22+; on macOS 15+ Go 1.24+). Linux x64/arm64 ({LINUX[product]}), Windows x64/arm64, macOS arm64. The native
library is inside the module, byte-identical to the one in the GitHub release `{product}-v{ver}`; a program embeds only the
library of its own platform and writes it to `{product}.CacheDir()` at the first start (`{product.upper()}_CACHE` moves it).
`{product.upper()}_LIBRARY` points to one of your own. Every C function `nextssl_<name>` of the
[C ABI]({REPO}/blob/main/docs/bindings/c-abi.md) is `{product}.Call("<name>", ...)`.

{EARLY}''')


# ---------------------------------------------------------------- Rust

RUST_CFG = {'linux-x64': ('linux', 'x86_64'), 'linux-arm64': ('linux', 'aarch64'), 'windows-x64': ('windows', 'x86_64'),
            'windows-arm64': ('windows', 'aarch64'), 'macos-arm64': ('macos', 'aarch64')}

RUST_NATIVE = '''//! The native library: the crate of this platform holds it (nothing is downloaded).
use std::path::{{Path, PathBuf}};
use std::{{env, fs, process}};

use crate::{{abi, Error}};

{uses}
#[cfg(not(any(
{any}
)))]
const LIBRARY: (&str, &[u8]) = ("", &[]);

fn fail(e: impl std::fmt::Display) -> Error {{
    Error::Library(e.to_string())
}}

fn var(name: &str) -> Option<PathBuf> {{
    env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}}

fn cache_dir() -> Result<PathBuf, Error> {{
    if let Some(d) = var("{env}_CACHE") {{
        return Ok(d);
    }}
    let home = || var("HOME");
    let dir = match env::consts::OS {{
        "windows" => var("LOCALAPPDATA").map(|d| d.join("{product}")),
        "macos" => home().map(|d| d.join("Library/Caches/{product}")),
        _ => var("XDG_CACHE_HOME")
            .or_else(|| home().map(|d| d.join(".cache")))
            .map(|d| d.join("{product}")),
    }};
    dir.ok_or_else(|| fail("no cache directory: set {env}_CACHE"))
}}

fn same(file: &Path, data: &[u8]) -> bool {{
    fs::read(file).is_ok_and(|have| have == data)
}}

/// The system loader needs a file, so the library is written to a directory of the user and compared with the crate
/// byte by byte at every start.
pub(crate) fn library() -> Result<PathBuf, Error> {{
    if let Some(p) = var("{env}_LIBRARY") {{
        return Ok(p);
    }}
    let (name, data) = LIBRARY;
    let (os, arch) = (env::consts::OS, env::consts::ARCH);
    if data.is_empty() {{
        return Err(fail(format!("no library for {{os}}/{{arch}}")));
    }}
    let dir = cache_dir()?.join(abi().version).join(format!("{{os}}-{{arch}}"));
    let lib = std::path::absolute(dir.join(name)).map_err(fail)?;
    if same(&lib, data) {{
        return Ok(lib);
    }}
    fs::create_dir_all(&dir).map_err(fail)?;
    let part = dir.join(format!("{{name}}.{{}}", process::id()));
    fs::write(&part, data).map_err(fail)?;
    if let Err(e) = fs::rename(&part, &lib) {{
        // Another process may have written it first; the part file is not needed then.
        let _ = fs::remove_file(&part);
        if !same(&lib, data) {{
            return Err(fail(e));
        }}
    }}
    Ok(lib)
}}
'''

RUST_SMOKE = '''//! Smoke test: cargo run --example smoke
use {product}::{{{names}}};

fn main() -> Result<(), Error> {{
    let n = {cls}::load()?;
    let digest: String = n.hash("sha3-512", b"abc")?.iter().map(|x| format!("{{x:02x}}")).collect();
    assert!(digest.starts_with("b751850b1a57168a5693cd924b6b096e"));
    let alg = Arg::from("ml-kem-1024");
    let keys = n.call("kem_keygen", &[alg, Arg::Null])?;
    let enc = n.call("kem_encaps", &[alg, Arg::Null, keys[0].bytes().into()])?;
    let dec = n.call(
        "kem_decaps",
        &[alg, Arg::Null, keys[1].bytes().into(), enc[0].bytes().into()],
    )?;
    assert!(enc[1] == dec[0] && dec[0].bytes().len() == 32);
    assert!(matches!(n.hash("no-such-algorithm", b""), Err(Error::Code(..))));
    assert_eq!({cls}::version(), "{ver}");
    let count = n.algorithms_json(None)?.matches("\\"id\\"").count();
    println!("{title} {{}} for Rust ok: {{count}} algorithms", {cls}::version());
    Ok(())
}}
'''


def rust(out, product, ver, libs, lic):
    """crates.io: one crate per platform with its library (the registry takes 10 MB per crate) and the crate <product>,
    which depends on the one of the target platform; cargo builds only that one."""
    title, _, summary = PRODUCTS[product]
    cls = title.replace('SSL', 'Ssl')
    ws = out / 'crates' / product
    common = f'''version = "{ver}"
edition = "2021"
rust-version = "1.85"
license = "Apache-2.0"
repository = "{REPO}"
readme = "README.md"
'''
    deps, uses, anys = '', '', []
    for platform, (name, data) in libs.items():
        osn, arch = RUST_CFG[platform]
        cfg = f'all(target_os = "{osn}", target_arch = "{arch}")'
        crate = f'{product}-{platform}'
        anys.append(cfg)
        deps += f'''
[target.'cfg({cfg})'.dependencies]
{crate} = {{ version = "={ver}", path = "../{crate}" }}
'''
        uses += f'#[cfg({cfg})]\nconst LIBRARY: (&str, &[u8]) = ({crate.replace("-", "_")}::NAME, {crate.replace("-", "_")}::LIBRARY);\n'
        c = ws / crate
        put(c / 'Cargo.toml', f'[package]\nname = "{crate}"\ndescription = "The native library of {title} for {platform}. '
                              f'Use the crate {product}."\n{common}include = ["src/**", "native/**", "licenses/**", '
                              '"README.md", "LICENSE"]\n\n[lib]\ndoctest = false\n')
        put(c / 'src/lib.rs', f'//! The native library of {title} {ver} for {platform}, used by the crate `{product}`.\n\n'
                              f'/// File name of the library.\npub const NAME: &str = "{name}";\n'
                              f'/// The library, byte-identical to the one in the GitHub release `{product}-v{ver}`.\n'
                              f'pub static LIBRARY: &[u8] = include_bytes!("../native/{name}");\n')
        put(c / 'native' / name, data)
        for k, v in lic.items():
            put(c / k, v)
        put(c / 'LICENSE', (ROOT / 'LICENSE').read_bytes())
        put(c / 'README.md', f'# {crate}\n\nThe native library of [{title}]({REPO}) {ver} for {platform}. It is a dependency of '
                             f'the crate [`{product}`](https://crates.io/crates/{product}); do not use it directly.\n')
    uses = uses.replace('const LIBRARY: (&str, &[u8]) = (', 'static LIBRARY: (&str, &[u8]) = (')
    d = ws / product
    put(ws / 'rustfmt.toml', read('bindings/rust/rustfmt.toml'))
    put(ws / 'Cargo.toml', '[workspace]\nresolver = "2"\nmembers = ["*"]\nexclude = ["target"]\n')
    put(d / 'Cargo.toml', f'''[package]
name = "{product}"
description = "{summary}. The native library comes with the crate."
{common}keywords = ["cryptography", "post-quantum", "pqc", "tls", "kem"]
categories = ["cryptography", "api-bindings"]
include = ["src/**", "examples/**", "README.md", "LICENSE"]

[dependencies]
libloading = "0.8"
zeroize = "1"
{deps}''')
    code = read('bindings/rust/src/lib.rs')
    code = swap(code,
                ('//! NextSSL (Next Superset Security Library) for Rust: an open, programmable archive of cryptographic '
                 'algorithms,\n//! post-quantum first.\n//!\n//! The crate calls the C ABI of the prebuilt NextSSL library of '
                 'the same release. On first use the library is\n//! downloaded from the GitHub release, checked against its '
                 'SHA256SUMS and cached.\n',
                 f'//! {summary} (Rust).\n//!\n//! The crate calls the C ABI of the prebuilt library, which comes with the '
                 'crate of the target platform.\n//! Nothing is downloaded at run time.\n'),
                ('"sha3-256"', '"sha3-512"'), ('"ml-kem-768"', '"ml-kem-1024"'),
                ('    release_url: &\'static str,\n', ''), ('            release_url: "",\n', ''),
                ('                (Some("release_url"), Some(v)) => abi.release_url = v,\n', ''),
                ('could not be found, downloaded, checked or loaded', 'could not be found, written or loaded'),
                ('    /// The main library of the release, downloaded and checked on first use (`NEXTSSL_LIBRARY` overrides '
                 'it,\n    /// `NEXTSSL_CACHE` moves the cache).\n',
                 f'    /// The library that comes with this crate (`{product.upper()}_LIBRARY` overrides it, '
                 f'`{product.upper()}_CACHE` moves the\n    /// directory it is written to).\n'),
                ("        // SAFETY: the file is the release's own library, its archive checked against SHA256SUMS, or the "
                 'one the\n        // user named in NEXTSSL_LIBRARY.\n',
                 "        // SAFETY: the file holds exactly the bytes of the platform crate (native::library compares them), or "
                 f'it is the\n        // one the user named in {product.upper()}_LIBRARY.\n'),
                ('native::library(false)', 'native::library()'),
                ('NextSSL release of this crate', f'{title} release of this crate'),
                ('A loaded NextSSL library', f'A loaded {title} library'))
    code, n = re.subn(r'    /// The library that also holds the GPL/LGPL algorithms\.\n    pub fn load_copyleft.*?\n    }\n\n', '',
                      code, flags=re.S)
    if n != 1:
        sys.exit('product_lang: load_copyleft not found in lib.rs')
    code = code.replace('use nextssl::', f'use {product}::').replace('nextssl::Error', f'{product}::Error')
    code = code.replace('NextSsl', cls).replace('"nextssl: ', f'"{product}: ').replace('"nextssl error ', f'"{product} error ')
    put(d / 'src/lib.rs', code)
    put(d / 'src/dispatch.rs', read('bindings/rust/src/dispatch.rs'))
    put(d / 'src/native.rs', RUST_NATIVE.format(product=product, env=product.upper(), uses=uses, any=',\n'.join(f'    {a}' for a in anys)))
    abi = re.sub(r'(?m)^release_url .*\n', '', read('bindings/rust/src/abi.txt'))
    put(d / 'src/abi.txt', re.sub(r'(?m)^version .*$', f'version {ver}', abi))
    put(d / 'examples/smoke.rs', RUST_SMOKE.format(product=product, cls=cls, title=title, ver=ver,
                                                     names=', '.join(sorted(['Arg', cls, 'Error']))))
    put(d / 'LICENSE', (ROOT / 'LICENSE').read_bytes())
    put(d / 'README.md', f'''# {title} for Rust

{summary}, part of [NextSSL]({REPO}).

```
cargo add {product}
```

```rust
use {product}::{{Arg, {cls}}};

let n = {cls}::load()?;
let digest = n.hash("sha3-512", b"abc")?;
let keys = n.call("kem_keygen", &["ml-kem-1024".into(), Arg::Null])?; // [pk, sk]
```

Rust 1.85+. Linux x64/arm64 ({LINUX[product]}), Windows x64/arm64, macOS arm64. The native library comes with the crate
`{product}-<platform>`, of which cargo builds only the one of your target; it is byte-identical to the one in the GitHub release
`{product}-v{ver}`. The system loader needs a file, so the library is written to a directory of the user at the first start
(`{product.upper()}_CACHE` moves it). `{product.upper()}_LIBRARY` points to a library of your own. Every C function `nextssl_<name>` of
the [C ABI]({REPO}/blob/main/docs/bindings/c-abi.md) is `call("<name>", ...)`.

{EARLY}''')


# ---------------------------------------------------------------- PHP

PHP_LIBRARY = '''    /** Path of the native library inside this package ({env}_LIBRARY names a library of your own instead). */
    public static function libraryPath(): string
    {{
        $override = getenv('{env}_LIBRARY');
        if ($override !== false && $override !== '') {{
            return $override;
        }}
        $plat = self::platformName();
        $lib = str_starts_with($plat, 'windows') ? '{product}.dll'
            : (str_starts_with($plat, 'macos') ? 'lib{product}.dylib' : 'lib{product}.so');
        $path = __DIR__ . DIRECTORY_SEPARATOR . 'native' . DIRECTORY_SEPARATOR . $plat . DIRECTORY_SEPARATOR . $lib;
        if (!is_file($path)) {{
            throw new \\RuntimeException("{product}: $path is missing from the package");
        }}
        return $path;
    }}

'''

PHP_TEST = '''<?php
// Smoke test: php -d ffi.enable=1 test.php (in the package), or with a Composer autoloader as the first argument
if (isset($argv[1])) {{
    require $argv[1];
}} else {{
    require __DIR__ . '/src/{title}Exception.php';
    require __DIR__ . '/src/{title}.php';
}}
use QudsLab\\{title}\\{title};
use QudsLab\\{title}\\{title}Exception;
$h = bin2hex({title}::hash('sha3-512', 'abc'));
if (!str_starts_with($h, 'b751850b1a57168a5693cd924b6b096e')) {{ fwrite(STDERR, "sha3-512: $h\\n"); exit(1); }}
[$pk, $sk] = {title}::call('kem_keygen', 'ml-kem-1024', null);
[$ct, $ss] = {title}::call('kem_encaps', 'ml-kem-1024', null, $pk);
[$ss2] = {title}::call('kem_decaps', 'ml-kem-1024', null, $sk, $ct);
if ($ss !== $ss2 || strlen($ss) !== 32) {{ fwrite(STDERR, "ml-kem-1024: differ\\n"); exit(1); }}
try {{ {title}::hash('no-such-algorithm', ''); fwrite(STDERR, "no error\\n"); exit(1); }} catch ({title}Exception $e) {{}}
if ({title}::version() !== '{ver}') {{ fwrite(STDERR, 'version ' . {title}::version() . "\\n"); exit(1); }}
echo '{title} ', {title}::version(), ' for PHP ok: ', count({title}::algorithms()), " algorithms\\n";
'''


def php(out, product, ver, libs, lic):
    """Packagist: the root of the repository QudsLab/<product>-php (a mirror, as QudsLab/nextssl-php is)."""
    title, _, summary = PRODUCTS[product]
    d = out / 'php' / product
    code = read('bindings/php/src/NextSSL.php')
    code = swap(code,
                (' * NextSSL (Next Superset Security Library) for PHP: an open, programmable archive of cryptographic '
                 'algorithms,\n * post-quantum first. Loads the NextSSL native library of the same release (downloaded once '
                 'from the GitHub\n * release, checked against its SHA256SUMS) with PHP FFI and calls its C ABI.\n',
                 f' * {summary} (PHP).\n * Loads the native library inside this package with PHP FFI and calls its C ABI; '
                 'nothing is downloaded.\n'),
                ("'sha3-256'", "'sha3-512'"), ("'ml-kem-768'", "'ml-kem-1024'"),
                ("    /** @return list<string|int> */\n    public static function callCopyleft(string $name, mixed ...$args): "
                 "array\n    {\n        return self::callOn(true, $name, ...$args);\n    }\n\n", ''),
                ("        return self::callOn(false, $name, ...$args);\n    }\n\n    /** @return list<string|int> */\n    private "
                 "static function callOn(bool $copyleft, string $name, mixed ...$args): array\n    {\n", ''),
                ('self::fn($name, $copyleft)', 'self::fn($name)'), ("self::fn('error_message', $copyleft)", "self::fn('error_message')"),
                ('private static function fn(string $name, bool $copyleft): FFI', 'private static function fn(string $name): FFI'),
                ("        $k = ($copyleft ? 'c:' : 'm:') . $name;\n", '        $k = $name;\n'),
                ('self::libraryPath($copyleft)', 'self::libraryPath()'),
                ('per C function (and library)', 'per C function'),
                ('of the main library', 'of the library'), ('no prebuilt library for', 'no library for'))
    code, n = re.subn(r'    public static function cacheDir\(\): string.*?(?=    /\*\* @var array<string,array\{0:string)',
                      lambda m: PHP_LIBRARY.format(env=product.upper(), product=product), code, flags=re.S)
    if n != 1:
        sys.exit('product_lang: download code not found in NextSSL.php')
    code = code.replace('NextSSL', title).replace('"nextssl: ', f'"{product}: ').replace("'nextssl '", f"'{product} '")
    put(d / 'src' / f'{title}.php', code)
    put(d / 'src' / f'{title}Exception.php', read('bindings/php/src/NextSSLException.php').replace('NextSSL', title)
        .replace('"nextssl error ', f'"{product} error '))
    abi = json.loads(read('bindings/php/src/abi.json'))
    abi['version'], abi['release_url'] = ver, f'{REPO}/releases/download/{product}-v{ver}'
    put(d / 'src/abi.json', json.dumps(abi, indent=1) + '\n')
    put(d / 'src/nextssl.h', read('bindings/php/src/nextssl.h'))
    for platform, (name, data) in libs.items():
        put(d / 'src/native' / platform / name, data)
    for k, v in lic.items():
        put(d / k, v)
    put(d / 'LICENSE', (ROOT / 'LICENSE').read_bytes())
    comp = json.loads(read('bindings/php/composer.json'))
    comp['name'] = f'qudslab/{product}'
    comp['description'] = f'{summary}. The native library is inside the package.'
    comp['keywords'] = ['cryptography', 'post-quantum', 'pqc', 'tls', 'kem', 'signature', 'hash', 'ffi']
    comp['autoload'] = {'psr-4': {f'QudsLab\\{title}\\': 'src/'}}
    put(d / 'composer.json', json.dumps(comp, indent=4, ensure_ascii=False).replace('\\/', '/') + '\n')
    put(d / 'test.php', PHP_TEST.format(title=title, ver=ver))
    put(d / '.gitattributes', '* -text\n')
    put(d / 'README.md', f'''# {title} for PHP

{summary}, part of [NextSSL]({REPO}).

```
composer require qudslab/{product}
```

```php
use QudsLab\\{title}\\{title};

$digest = {title}::hash('sha3-512', 'abc');
[$pk, $sk] = {title}::call('kem_keygen', 'ml-kem-1024', null);
[$ct, $ss] = {title}::call('kem_encaps', 'ml-kem-1024', null, $pk);
```

PHP 8.1+ with the FFI extension (`ffi.enable=1` for web requests, or `preload`). Linux x64/arm64 ({LINUX[product]}), Windows
x64/arm64, macOS arm64. The native libraries are inside the package, byte-identical to those in the GitHub release
`{product}-v{ver}`; `{product.upper()}_LIBRARY` points to one of your own. Every C function `nextssl_<name>` of the
[C ABI]({REPO}/blob/main/docs/bindings/c-abi.md) is `{title}::call('<name>', ...)`.

{EARLY}''')


# ---------------------------------------------------------------- Elixir

ELIXIR_NATIVE = '''defmodule {title}.Native do
  @moduledoc false
  # Finds the native library inside this package. Nothing is downloaded.

  alias {title}.{{ABI, Nif}}

  def library do
    key = __MODULE__

    case :persistent_term.get(key, nil) do
      nil ->
        # One process loads, the others wait for it.
        :global.trans({{key, self()}}, fn ->
          with nil <- :persistent_term.get(key, nil) do
            lib = open(path())
            :persistent_term.put(key, lib)
            lib
          end
        end, [node()])

      lib ->
        lib
    end
  end

  defp open(path) do
    case Nif.load(path) do
      {{:ok, lib}} -> lib
      {{:error, text}} -> raise "{product}: cannot load #{{path}}: #{{text}}"
    end
  end

  @doc "Path of the library; {env}_LIBRARY names a library of your own instead."
  def path do
    case System.get_env("{env}_LIBRARY") do
      own when own in [nil, ""] -> Application.app_dir(:{product}, Path.join("priv/native", platform()))
      own -> own
    end
  end

  defp platform do
    cpu =
      case to_string(:erlang.system_info(:system_architecture)) do
        "x86_64" <> _ -> "x64"
        "aarch64" <> _ -> "arm64"
        "arm64" <> _ -> "arm64"
        "arm-apple" <> _ -> "arm64"
        other -> other
      end

    case {{:os.type(), cpu}} do
      {{{{:unix, :linux}}, c}} when c in ["x64", "arm64"] -> "linux-#{{c}}/lib{product}.so"
      {{{{:unix, :darwin}}, "arm64"}} -> "macos-arm64/lib{product}.dylib"
      {{os, c}} -> raise "{product} #{{ABI.version()}}: no library for #{{inspect(os)}} #{{c}}"
    end
  end
end
'''

ELIXIR_TEST = '''defmodule {title}Test do
  use ExUnit.Case

  test "round trip" do
    assert String.starts_with?(Base.encode16({title}.hash!("sha3-512", "abc"), case: :lower), "b751850b1a57168a5693cd924b6b096e")
    [pk, sk] = {title}.call!("kem_keygen", ["ml-kem-1024", nil])
    [ct, ss] = {title}.call!("kem_encaps", ["ml-kem-1024", nil, pk])
    assert [^ss] = {title}.call!("kem_decaps", ["ml-kem-1024", nil, sk, ct])
    assert byte_size(ss) == 32
    assert {{:error, %{title}.Error{{code: code}}}} = {title}.call("hash_with", ["no-such-algorithm", nil, ""])
    assert code != 0
    assert_raise ArgumentError, fn -> {title}.call("hash_with", ["sha3-512"]) end
    assert {title}.version() == "{ver}"
    count = length(String.split({title}.algorithms_json!(), ~s("id"))) - 1
    IO.puts("{title} #{{{title}.version()}} for Elixir ok: #{{count}} algorithms")
  end
end
'''


def elixir(out, product, ver, libs, lic):
    """Hex: the Elixir binding (Linux, macOS) with the libraries of those platforms in priv/native."""
    title, _, summary = PRODUCTS[product]
    d = out / 'hex' / product

    def rename(text):
        return text.replace('NextSSL', title).replace('nextssl_nif', f'{product}_nif')

    code = read('bindings/elixir/lib/nextssl.ex')
    code = swap(code,
                ('  NextSSL (Next Superset Security Library): an open, programmable archive of cryptographic algorithms,\n'
                 '  post-quantum first.\n', f'  {summary}.\n'),
                ('"sha3-256"', '"sha3-512"'), ('"ml-kem-768"', '"ml-kem-1024"'),
                ('  On first use the native library of the same release is downloaded from the GitHub release and checked '
                 'against\n  its SHA256SUMS (`NEXTSSL_CACHE` moves the cache, `NEXTSSL_LIBRARY` names a library of your own).\n',
                 f'  The native library is inside this package; `{product.upper()}_LIBRARY` names a library of your own '
                 'instead.\n'),
                ('Calls `nextssl_<name>`. Option `copyleft: true` uses the library that also holds the GPL/LGPL algorithms.',
                 'Calls `nextssl_<name>` with the inputs in signature order.'),
                ('  @spec call(String.t(), [binary | nil | non_neg_integer], keyword) ::',
                 '  @spec call(String.t(), [binary | nil | non_neg_integer]) ::'),
                ('def call(name, args, opts \\\\ [])', 'def call(name, args)'),
                ('Native.library(opts[:copyleft] == true)', 'Native.library()'),
                ('Like `call/3`', 'Like `call/2`'),
                ('def call!(name, args, opts \\\\ [])', 'def call!(name, args)'), ('case call(name, args, opts) do', 'case call(name, args) do'),
                ('of the main library', 'of the library'), ('unknown function nextssl_', 'unknown function  nextssl_'))
    code = rename(code).replace('"nextssl: unknown function  ', f'"{product}: unknown function ')
    put(d / 'lib' / f'{product}.ex', code)
    abi = read('bindings/elixir/lib/nextssl/abi.ex')
    abi, n = re.subn(r'def version, do: "[^"]*"\n  def release_url, do: "[^"]*"\n', f'def version, do: "{ver}"\n', abi)
    if n != 1:
        sys.exit('product_lang: version not found in abi.ex')
    put(d / 'lib' / product / 'abi.ex', rename(abi))
    put(d / 'lib' / product / 'error.ex', rename(read('bindings/elixir/lib/nextssl/error.ex')))
    put(d / 'lib' / product / 'nif.ex', rename(swap(read('bindings/elixir/lib/nextssl/nif.ex'), ('app_dir(:nextssl,', f'app_dir(:{product},'))))
    put(d / 'lib' / product / 'native.ex', ELIXIR_NATIVE.format(title=title, product=product, env=product.upper()))
    put(d / 'c_src' / f'{product}_nif.c', swap(read('bindings/elixir/c_src/nextssl_nif.c'),
                                              ('Elixir.NextSSL.Nif', f'Elixir.{title}.Nif'),
                                              ('(signatures, download, retry with larger buffers) is in lib/nextssl.ex',
                                               f'(signatures, retry with larger buffers) is in lib/{product}.ex')))
    put(d / 'c_src/dispatch.h', read('bindings/elixir/c_src/dispatch.h'))
    put(d / 'Makefile', rename(read('bindings/elixir/Makefile')))
    mix = read('bindings/elixir/mix.exs')
    old = re.search(r'@version "([^"]+)"', mix).group(1)
    mix = swap(mix, (f'@version "{old}"', f'@version "{ver}"'), ('app: :nextssl', f'app: :{product}'),
               ('NextSSL (Next Superset Security Library): open archive of cryptographic algorithms, post-quantum first',
                f'{summary}. The native library is inside the package.'),
               ('files: ~w(lib c_src/nextssl_nif.c c_src/dispatch.h Makefile mix.exs README.md LICENSE)',
                f'files: ~w(lib priv/native licenses c_src/{product}_nif.c c_src/dispatch.h Makefile mix.exs README.md LICENSE)'),
               ('extra_applications: [:crypto, :inets, :public_key, :ssl]', 'extra_applications: []'),
               ('github.com/QudsLab/NextSSL', 'github.com/QudsLab/@@'))
    put(d / 'mix.exs', mix.replace('NextSSL', title).replace('QudsLab/@@', 'QudsLab/NextSSL'))
    for platform, (name, data) in libs.items():
        if not platform.startswith('windows'):  # the NIF needs dlopen; Windows is not supported by this binding
            put(d / 'priv/native' / platform / name, data)
    for k, v in lic.items():
        put(d / k, v)
    put(d / 'LICENSE', (ROOT / 'LICENSE').read_bytes())
    put(d / '.gitignore', read('bindings/elixir/.gitignore'))
    put(d / 'test' / f'{product}_test.exs', ELIXIR_TEST.format(title=title, ver=ver))
    put(d / 'test/test_helper.exs', read('bindings/elixir/test/test_helper.exs'))
    put(d / 'README.md', f'''# {title} for Elixir

{summary}, part of [NextSSL]({REPO}).

```
{{:{product}, "~> {ver}"}}
```

Needs Elixir 1.16+, OTP 25+ and a C compiler (a small NIF loads the library). Windows is not supported.

```elixir
digest = {title}.hash!("sha3-512", "abc")
[pk, sk] = {title}.call!("kem_keygen", ["ml-kem-1024", nil])
[ct, ss] = {title}.call!("kem_encaps", ["ml-kem-1024", nil, pk])
```

Linux x64/arm64 ({LINUX[product]}) and macOS arm64. The native libraries are inside the package, byte-identical to those in
the GitHub release `{product}-v{ver}`; `{product.upper()}_LIBRARY` points to one of your own. Every C function `nextssl_<name>` of the
[C ABI]({REPO}/blob/main/docs/bindings/c-abi.md) is `{title}.call("<name>", [...])`.

{EARLY}''')


# ---------------------------------------------------------------- JavaScript (npm, JSR)

JS_MOD = '''// @ts-self-types="./mod.d.ts"
// {summary}, for JavaScript and TypeScript:
// browsers, Node 18+, Deno, Bun. All algorithms are in one WebAssembly module inside this package; nothing is
// downloaded from elsewhere. TLS 1.3 is in it too: the tls_* functions turn bytes into bytes, your code owns the socket.
import {{ load as loadModule, {cls}Error }} from './loader.js';

export {{ {cls}Error }};
/** The {title} release of this package. */
export const version = '{ver}';

let shared = null;

async function bytes() {{
  const {{ default: parts }} = await import('./wasm.js');
  const text = atob(parts.join(''));
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}}

async function open(source) {{
  const m = await loadModule(source ?? await bytes());
  const call = m.call;
  return {{
    call,
    hash: (alg, data) => call('hash_with', alg, null, data)[0],
    algorithms: (kind = null) => JSON.parse(new TextDecoder().decode(call('algorithms_json', kind)[0])).algorithms,
  }};
}}

/**
 * The library. Without an argument the module inside this package is used and shared by every caller; `source` (URL,
 * Response, bytes or WebAssembly.Module) loads a copy of {product}.wasm that you host yourself.
 */
export function load(source) {{
  if (source !== undefined) return open(source);
  shared ??= open().catch((e) => {{ shared = null; throw e; }});
  return shared;
}}
'''

JS_DTS = '''/** A non-zero return code of a {title} call. */
export declare class {cls}Error extends Error {{
  constructor(code: number, message: string);
  code: number;
}}

/** One algorithm of the library (parsed nextssl_algorithms_json). */
export interface Algorithm {{
  id: string;
  kind: string;
  [key: string]: unknown;
}}

/** The loaded library. */
export interface {cls} {{
  /**
   * Call nextssl_<name> of the C ABI. Arguments follow the C signature: string (or null) for `const char*`,
   * Uint8Array for inputs, number (bigint for u64) for scalars. Outputs are returned in order.
   */
  call(name: string, ...args: unknown[]): Array<Uint8Array | number | bigint>;
  /** Digest of `data`. */
  hash(alg: string, data: Uint8Array): Uint8Array;
  /** Every algorithm of the library, or those of one kind (for example 'kem'). */
  algorithms(kind?: string | null): Algorithm[];
}}

/** The {title} release of this package. */
export declare const version: string;

/** The library; without `source` the module inside this package, shared by every caller. */
export declare function load(source?: string | URL | Response | BufferSource | WebAssembly.Module): Promise<{cls}>;
'''

JS_TEST = '''// Smoke test: node test.mjs (or deno run test.mjs, bun test.mjs) in the package directory
import {{ load, version, {cls}Error }} from './mod.js';
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const check = (ok, what) => {{ if (!ok) throw new Error(what); }};
const n = await load();
check(n === await load(), 'the library is not shared');
check(hex(n.hash('sha3-512', new TextEncoder().encode('abc'))).startsWith('b751850b1a57168a5693cd924b6b096e'), 'sha3-512');
const [pk, sk] = n.call('kem_keygen', 'ml-kem-1024', null);
const [ct, ss] = n.call('kem_encaps', 'ml-kem-1024', null, pk);
check(ss.length === 32 && hex(n.call('kem_decaps', 'ml-kem-1024', null, sk, ct)[0]) === hex(ss), 'ml-kem-1024');
const [vk, sk2] = n.call('sign_keygen', 'ml-dsa-87', null);
const msg = new TextEncoder().encode('message');
const [sig] = n.call('sign_detached', 'ml-dsa-87', null, sk2, msg, null);
n.call('verify_detached', 'ml-dsa-87', null, vk, msg, null, sig);
for (const f of [
  () => {{ sig[0] ^= 1; n.call('verify_detached', 'ml-dsa-87', null, vk, msg, null, sig); }},
  () => n.hash('no-such-algorithm', new Uint8Array(0)),
]) {{
  let code = 0;
  try {{ f(); }} catch (e) {{ check(e instanceof {cls}Error, String(e)); code = e.code; }}
  check(code !== 0, 'no error');
}}
check(version === '{ver}', 'version');
console.log(`{title} ${{version}} for JavaScript ok: ${{n.algorithms().length}} algorithms`);
'''


def wasm_exports(data):
    """Names of the exported functions of a WebAssembly module (its export section)."""
    def leb(i):
        n = shift = 0
        while True:
            b = data[i]
            n |= (b & 127) << shift
            i, shift = i + 1, shift + 7
            if b < 128:
                return n, i
    if data[:8] != b'\0asm\1\0\0\0':
        sys.exit('product_lang: not a WebAssembly module')
    i = 8
    while i < len(data):
        sid = data[i]
        size, i = leb(i + 1)
        if sid == 7:
            count, i = leb(i)
            names = set()
            for _ in range(count):
                n, i = leb(i)
                name, kind = data[i:i + n].decode(), data[i + n]
                _, i = leb(i + n + 1)
                if kind == 0:
                    names.add(name)
            return names
        i += size
    return set()


def js(out, product, ver, dist, lic):
    """npm <product> and JSR @qudslab/<product>: the product as one WebAssembly module (tools/product_wasm.sh)."""
    title, _, summary = PRODUCTS[product]
    cls = title.replace('SSL', 'Ssl')
    src = dist / f'{product}-{ver}.wasm'
    if not src.is_file():
        sys.exit(f'product_lang: {src} is missing (tools/product_wasm.sh)')
    data = src.read_bytes()
    exports = wasm_exports(data)
    sigs = {k: v for k, v in wasm_algos.abi_signatures().items() if f'nextssl_{k}' in exports}
    if 'kem_keygen' not in sigs or 'algorithms_json' not in sigs:
        sys.exit(f'product_lang: {src.name} does not export the C ABI')
    loader = swap(wasm_algos.LOADER,
                  ('/*SIG*/', json.dumps(sigs, sort_keys=True, indent=1)),
                  ('  x.nextssl_module_init();\n', ''), (', selftest: () => x.nextssl_selftest() }', ' }'),
                  ('nextssl error ', f'{product} error '))
    loader = loader[loader.index('const SIG = '):].replace('NextsslError', f'{cls}Error')
    b64 = base64.b64encode(data).decode()
    # JSR takes files under 4 MB: 3 MiB of text per file
    parts = [b64[i:i + (3 << 20)] for i in range(0, len(b64), 3 << 20)]
    names = [f'wasm-{i}.js' for i in range(len(parts))]
    head = '// @generated by tools/product_lang.py. DO NOT EDIT.\n'
    keywords = ['cryptography', 'post-quantum', 'pqc', 'wasm', 'webassembly', 'kem', 'signature', 'hash']
    files = ['mod.js', 'mod.d.ts', 'loader.js', 'wasm.js', *names, 'README.md', 'LICENSE', 'licenses']
    for reg in ('npm', 'jsr'):
        d = out / reg / product
        put(d / 'mod.js', JS_MOD.format(title=title, cls=cls, product=product, summary=summary, ver=ver))
        put(d / 'mod.d.ts', JS_DTS.format(title=title, cls=cls))
        put(d / 'loader.js', f'{head}// The loader of the {title} WebAssembly module (from tools/wasm_algos.py).\n{loader}')
        for f, text in zip(names, parts):
            put(d / f, f"{head}export default '{text}';\n")
        put(d / 'wasm.js', f'{head}// {product}.wasm ({len(data)} bytes) in base64.\n'
            + ''.join(f"import p{i} from './{f}';\n" for i, f in enumerate(names))
            + f"export default [{', '.join(f'p{i}' for i in range(len(names)))}];\n")
        put(d / 'test.mjs', JS_TEST.format(title=title, cls=cls, ver=ver))
        for k, v in lic.items():
            put(d / k, v)
        put(d / 'LICENSE', (ROOT / 'LICENSE').read_bytes())
        cmd = f'npm install {product}' if reg == 'npm' else f'deno add jsr:@qudslab/{product}'
        name = product if reg == 'npm' else f'@qudslab/{product}'
        host = (f'`{product}/{product}.wasm` is the same module as a file, for apps that host it themselves: '
                f"`load('/{product}.wasm')`.\n" if reg == 'npm' else '')
        put(d / 'README.md', f"""# {title} for JavaScript / TypeScript

{summary}, part of [NextSSL]({REPO}).

```
{cmd}
```

```js
import {{ load }} from '{name}';

const ssl = await load();
const digest = ssl.hash('sha3-512', new TextEncoder().encode('abc'));
const [pk, sk] = ssl.call('kem_keygen', 'ml-kem-1024', null);
const [ct, ss] = ssl.call('kem_encaps', 'ml-kem-1024', null, pk);
```

Browsers, Node 18+, Deno, Bun. All algorithms of {title} are in one WebAssembly module inside this package. {host}
Every C function `nextssl_<name>` of the [C ABI]({REPO}/blob/main/docs/bindings/c-abi.md) is `call('<name>', ...)`.

TLS 1.3 is included. The library never opens a socket: your code gives it the bytes that arrive (`tls_push`) and sends the
bytes it returns (`tls_pull`), for example over `node:net`. A browser page has no TCP, so there it needs a transport such as
a WebSocket. See [TLS 1.3]({REPO}/blob/main/docs/bindings/c-abi.md#tls-13).

{EARLY}""")
    put(out / 'npm' / product / f'{product}.wasm', data)
    put(out / 'npm' / product / 'package.json', json.dumps({
        'name': product, 'version': ver, 'description': f'{summary}. WebAssembly.',
        'license': 'Apache-2.0', 'author': 'QudsLab', 'type': 'module', 'homepage': REPO,
        'repository': {'type': 'git', 'url': f'git+{REPO}.git'}, 'bugs': {'url': f'{REPO}/issues'},
        'keywords': keywords, 'main': './mod.js', 'types': './mod.d.ts',
        'exports': {'.': {'types': './mod.d.ts', 'default': './mod.js'}, f'./{product}.wasm': f'./{product}.wasm'},
        'files': files + [f'{product}.wasm'], 'engines': {'node': '>=18'}, 'sideEffects': False,
    }, indent=2) + '\n')
    put(out / 'jsr' / product / 'jsr.json', json.dumps({
        'name': f'@qudslab/{product}', 'version': ver, 'license': 'Apache-2.0', 'exports': './mod.js',
        'publish': {'include': [f'{f}/**' if f == 'licenses' else f for f in files]},
    }, indent=2) + '\n')


NUGET_CONFIG = '''<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="built" value="../nupkg" />
  </packageSources>
</configuration>
'''


def main():
    makers = {'nuget': nuget, 'maven': maven, 'gem': gem, 'lua': lua, 'dart': dart, 'go': go, 'crates': rust, 'php': php,
              'hex': elixir, 'js': js}
    args = sys.argv[1:]
    only = args.pop().removeprefix('--only=').split(',') if len(args) == 3 and args[2].startswith('--only=') else list(makers)
    if len(args) != 2 or not set(only) <= set(makers):
        sys.exit(__doc__)
    dist, out = pathlib.Path(args[0]), pathlib.Path(args[1])
    ver = version()
    if out.exists():
        shutil.rmtree(out)
    put(out / 'nuget-test/nuget.config', NUGET_CONFIG)  # next to the packages `dotnet pack` wrote to ../nupkg
    for product in PRODUCTS:
        libs, lic = libraries(dist, product, ver)
        for name in only:
            makers[name](out, product, ver, dist if name == 'js' else libs, lic)
        print(f'product_lang: {product} {ver}: {len(libs)} libraries, {sum(len(b) for _, b in libs.values()):,} bytes, '
              f'{len(lic)} license files')


if __name__ == '__main__':
    main()
