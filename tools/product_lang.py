#!/usr/bin/env python3
"""NuGet and Maven packages of the products TinySSL and CommonSSL, made from their GitHub release archives.

    python3 tools/product_lang.py DIST OUT      DIST holds <product>-<version>-<platform>.tar.gz of every platform
                                                (the release <product>-v<version>); writes for each product
                                                OUT/nuget/<product>/    a .NET project, ready for `dotnet pack`
                                                OUT/nuget-test/<product>/  a console project that uses the package
                                                OUT/maven/<product>/    a Maven project, ready for `mvn verify`
                                                OUT/gem/<product>/<platform>/  a platform gem, ready for `gem build`
                                                OUT/gem-test/test-<product>.rb   its smoke test
                                                OUT/lua/<product>-lua-<version>/  the LuaRocks source (all libraries)
                                                OUT/lua/<product>-<version>-1.rockspec, OUT/lua/test-<product>.lua

The code is the NextSSL binding of the language (bindings/dotnet, bindings/java) under the product's name. The
difference is where the native library comes from: it is inside the package, byte-identical to the one in the release
archive, and nothing is downloaded.
"""
import json
import pathlib
import re
import shutil
import sys
import tarfile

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

.NET 8+. Linux x64/arm64 (glibc 2.39 or newer), Windows x64/arm64, macOS arm64. The native library is inside the package,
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


NUGET_CONFIG = '''<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="built" value="../nupkg" />
  </packageSources>
</configuration>
'''


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    dist, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    ver = version()
    if out.exists():
        shutil.rmtree(out)
    put(out / 'nuget-test/nuget.config', NUGET_CONFIG)  # next to the packages `dotnet pack` wrote to ../nupkg
    for product in PRODUCTS:
        libs, lic = libraries(dist, product, ver)
        nuget(out, product, ver, libs, lic)
        maven(out, product, ver, libs, lic)
        gem(out, product, ver, libs, lic)
        lua(out, product, ver, libs, lic)
        dart(out, product, ver, libs, lic)
        print(f'product_lang: {product} {ver}: {len(libs)} libraries, {sum(len(b) for _, b in libs.values()):,} bytes, '
              f'{len(lic)} license files')


if __name__ == '__main__':
    main()
