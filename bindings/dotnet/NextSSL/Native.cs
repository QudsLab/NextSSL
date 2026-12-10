using System.Formats.Tar;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace QudsLab.NextSSL;

/// <summary>Locates, downloads (once) and verifies the NextSSL native library of this release.</summary>
public static class Native
{
    /// <summary>GitHub release platform of this process, e.g. linux-x64.</summary>
    public static string PlatformName()
    {
        string? os = OperatingSystem.IsLinux() ? "linux" : OperatingSystem.IsMacOS() ? "macos" : OperatingSystem.IsWindows() ? "windows" : null;
        string? arch = RuntimeInformation.ProcessArchitecture switch { Architecture.X64 => "x64", Architecture.Arm64 => "arm64", _ => null };
        string p = $"{os}-{arch}";
        if (os is null || arch is null || p == "macos-x64")
            throw new PlatformNotSupportedException($"nextssl {Abi.Version}: no prebuilt library for {RuntimeInformation.OSDescription} {RuntimeInformation.ProcessArchitecture}");
        return p;
    }

    /// <summary>Cache directory (NEXTSSL_CACHE overrides it).</summary>
    public static string CacheDir()
    {
        var d = Environment.GetEnvironmentVariable("NEXTSSL_CACHE");
        if (!string.IsNullOrEmpty(d)) return d;
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create), "nextssl");
    }

    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromMinutes(10), DefaultRequestHeaders = { { "User-Agent", "nextssl-dotnet/" + Abi.Version } } };

    /// <summary>Path of the native library; NEXTSSL_LIBRARY overrides it.</summary>
    public static string LibraryPath(bool copyleft = false)
    {
        var o = Environment.GetEnvironmentVariable("NEXTSSL_LIBRARY");
        if (!string.IsNullOrEmpty(o)) return o;
        string plat = PlatformName();
        string key = plat + (copyleft ? "-copyleft" : "");
        string archive = $"nextssl-{Abi.Version}-{key}.tar.gz";
        string lib = plat.StartsWith("windows") ? "nextssl_ffi.dll" : plat.StartsWith("macos") ? "libnextssl_ffi.dylib" : "libnextssl_ffi.so";
        string dest = Path.Combine(CacheDir(), Abi.Version, key);
        if (File.Exists(Path.Combine(dest, "VERIFIED"))) return Path.Combine(dest, lib);
        string sums = Http.GetStringAsync(Abi.ReleaseUrl + "/SHA256SUMS").GetAwaiter().GetResult();
        string? want = null;
        foreach (var line in sums.Split('\n'))
        {
            var f = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (f.Length == 2 && f[1].TrimStart('*') == archive) want = f[0];
        }
        if (want is null) throw new InvalidOperationException($"nextssl: {archive} is not in the release's SHA256SUMS");
        byte[] data = Http.GetByteArrayAsync($"{Abi.ReleaseUrl}/{archive}").GetAwaiter().GetResult();
        string got = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        if (got != want) throw new InvalidOperationException($"nextssl: {archive} has SHA-256 {got}, expected {want}");
        Directory.CreateDirectory(dest);
        bool found = false;
        using (var gz = new GZipStream(new MemoryStream(data), CompressionMode.Decompress))
        using (var tar = new TarReader(gz))
        {
            for (var e = tar.GetNextEntry(); e is not null; e = tar.GetNextEntry())
            {
                string name = Path.GetFileName(e.Name);
                if (e.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile) || e.DataStream is null) continue;
                if (name != lib && name != "LICENSE" && name != "BUILD_INFO.txt") continue;
                string tmp = Path.Combine(dest, Path.GetRandomFileName());
                using (var fs = File.Create(tmp)) e.DataStream.CopyTo(fs);
                File.Move(tmp, Path.Combine(dest, name), true);
                found |= name == lib;
            }
        }
        if (!found) throw new InvalidOperationException($"nextssl: {archive} holds no {lib}");
        File.WriteAllText(Path.Combine(dest, "VERIFIED"), want + "\n");
        return Path.Combine(dest, lib);
    }
}
