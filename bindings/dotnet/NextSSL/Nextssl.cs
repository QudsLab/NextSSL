using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace QudsLab.NextSSL;

internal static class Abi
{
    internal static readonly string Version;
    internal static readonly string ReleaseUrl;
    internal static readonly Dictionary<string, string[]> Signatures;

    static Abi()
    {
        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("abi.json")!;
        using var doc = JsonDocument.Parse(s);
        Version = doc.RootElement.GetProperty("version").GetString()!;
        ReleaseUrl = doc.RootElement.GetProperty("release_url").GetString()!;
        Signatures = doc.RootElement.GetProperty("signatures").EnumerateObject()
            .ToDictionary(p => p.Name, p => p.Value.EnumerateArray().Select(x => x.GetString()!).ToArray());
    }
}

/// <summary>A non-zero return code of a NextSSL call.</summary>
public sealed class NextsslException(int code, string message) : Exception($"nextssl error {code}: {message}")
{
    /// <summary>The NextSSL return code.</summary>
    public int Code { get; } = code;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CIn { public nint Ptr; public nuint Len; }

[StructLayout(LayoutKind.Sequential)]
internal struct COut { public nint Ptr; public nuint Cap; public nuint Len; }

/// <summary>
/// NextSSL (Next Superset Security Library): every C function nextssl_&lt;name&gt; as Call("&lt;name&gt;", ...):
/// string (or null) for const char*, byte[] for inputs, integers for scalars; outputs come back in order
/// (byte[] for buffers, ulong for out-values). Early development: not audited, not for production.
/// </summary>
public sealed class Nextssl
{
    const int ErrBadOutputLen = 10;
    static readonly object Gate = new();
    static Nextssl? main, copyleft;

    readonly nint handle;
    readonly Dictionary<string, nint> fns = new();

    Nextssl(string path) { handle = NativeLibrary.Load(path); }

    /// <summary>The NextSSL release of this package.</summary>
    public static string Version => Abi.Version;

    /// <summary>The process-wide library (copyleft: the one that also holds the GPL/LGPL algorithms).</summary>
    public static Nextssl Load(bool withCopyleft = false)
    {
        lock (Gate)
        {
            if (withCopyleft) return copyleft ??= new Nextssl(Native.LibraryPath(true));
            return main ??= new Nextssl(Native.LibraryPath(false));
        }
    }

    nint Sym(string name)
    {
        lock (fns)
        {
            if (!fns.TryGetValue(name, out var f)) fns[name] = f = NativeLibrary.GetExport(handle, "nextssl_" + name);
            return f;
        }
    }

    /// <summary>Text of a NextSSL return code.</summary>
    public unsafe string ErrorMessage(int code)
    {
        var f = (delegate* unmanaged<int, nint>)Sym("error_message");
        return Marshal.PtrToStringUTF8(f(code)) ?? "";
    }

    /// <summary>Call nextssl_&lt;name&gt; on this library.</summary>
    public object[] Invoke(string name, params object?[] args)
    {
        if (!Abi.Signatures.TryGetValue(name, out var codes)) throw new ArgumentException($"nextssl: unknown function nextssl_{name}");
        nint f = Sym(name);
        int[]? caps = null;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            var allocs = new List<nint>();
            var outs = new List<(string Kind, nint Ptr)>();
            var argv = new nint[codes.Length];
            int ai = 0, oi = 0;
            nint Alloc(int n) { var p = Marshal.AllocHGlobal(Math.Max(n, 1)); allocs.Add(p); return p; }
            object? Next() => ai < args.Length ? args[ai++] : throw new ArgumentException($"nextssl_{name}: too few arguments");
            try
            {
                for (int i = 0; i < codes.Length; i++)
                {
                    switch (codes[i])
                    {
                        case "S":
                            {
                                var v = Next();
                                if (v is null) { argv[i] = 0; break; }
                                var b = Encoding.UTF8.GetBytes((string)v);
                                var p = Alloc(b.Length + 1);
                                Marshal.Copy(b, 0, p, b.Length);
                                Marshal.WriteByte(p, b.Length, 0);
                                argv[i] = p;
                                break;
                            }
                        case "I":
                            {
                                var b = (byte[]?)Next() ?? [];
                                var p = Alloc(b.Length);
                                Marshal.Copy(b, 0, p, b.Length);
                                var s = Alloc(Marshal.SizeOf<CIn>());
                                Marshal.StructureToPtr(new CIn { Ptr = b.Length > 0 ? p : 0, Len = (nuint)b.Length }, s, false);
                                argv[i] = s;
                                break;
                            }
                        case "O":
                            {
                                int cap = caps is null ? 4096 : caps[oi];
                                oi++;
                                var p = Alloc(cap);
                                var s = Alloc(Marshal.SizeOf<COut>());
                                Marshal.StructureToPtr(new COut { Ptr = p, Cap = (nuint)cap, Len = 0 }, s, false);
                                outs.Add(("O", s));
                                argv[i] = s;
                                break;
                            }
                        case "P64": case "P32": case "PZ":
                            {
                                var s = Alloc(8);
                                Marshal.WriteInt64(s, 0);
                                outs.Add((codes[i], s));
                                argv[i] = s;
                                break;
                            }
                        default:
                            argv[i] = unchecked((nint)Convert.ToUInt64(Next()));
                            break;
                    }
                }
                if (ai != args.Length) throw new ArgumentException($"nextssl_{name}: {args.Length} argument(s) given, {ai} used");
                int rc = QudsLab.NextSSL.Invoke.Call(f, argv);
                if (name == "abi_version") return [(ulong)(uint)rc];
                if (rc == ErrBadOutputLen && caps is null)
                {
                    caps = outs.Where(o => o.Kind == "O").Select(o => { var c = Marshal.PtrToStructure<COut>(o.Ptr); return (int)Math.Max(c.Len, c.Cap); }).ToArray();
                    continue;
                }
                if (rc != 0) throw new NextsslException(rc, ErrorMessage(rc));
                var res = new object[outs.Count];
                for (int k = 0; k < outs.Count; k++)
                {
                    var (kind, ptr) = outs[k];
                    if (kind == "O")
                    {
                        var c = Marshal.PtrToStructure<COut>(ptr);
                        var b = new byte[(int)c.Len];
                        Marshal.Copy(c.Ptr, b, 0, b.Length);
                        res[k] = b;
                    }
                    else res[k] = kind == "P32" ? (ulong)(uint)Marshal.ReadInt32(ptr) : (ulong)Marshal.ReadInt64(ptr);
                }
                return res;
            }
            finally
            {
                foreach (var p in allocs) Marshal.FreeHGlobal(p);
            }
        }
        throw new NextsslException(ErrBadOutputLen, ErrorMessage(ErrBadOutputLen));
    }

    /// <summary>Call nextssl_&lt;name&gt; on the main library.</summary>
    public static object[] Call(string name, params object?[] args) => Load().Invoke(name, args);

    /// <summary>Digest of data with a safe/standard hash algorithm.</summary>
    public static byte[] Hash(string alg, byte[] data, string? parameters = null) => (byte[])Call("hash_with", alg, parameters, data)[0];

    /// <summary>Every algorithm of the main library (JSON objects).</summary>
    public static List<JsonElement> Algorithms(string? kind = null)
    {
        using var doc = JsonDocument.Parse((byte[])Call("algorithms_json", kind)[0]);
        return doc.RootElement.GetProperty("algorithms").EnumerateArray().Select(e => e.Clone()).ToList();
    }
}
