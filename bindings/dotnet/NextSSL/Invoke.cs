// Calls a NextSSL C function with 0..9 pointer-size arguments (every argument of the C ABI is a pointer,
// size_t, u64 or a smaller integer, all passed in 64-bit registers on the platforms NextSSL ships).
namespace QudsLab.NextSSL;

internal static unsafe class Invoke
{
    internal static int Call(nint f, nint[] a)
    {
        switch (a.Length)
        {
            case 0: return ((delegate* unmanaged<int>)f)();
            case 1: return ((delegate* unmanaged<nint, int>)f)(a[0]);
            case 2: return ((delegate* unmanaged<nint, nint, int>)f)(a[0], a[1]);
            case 3: return ((delegate* unmanaged<nint, nint, nint, int>)f)(a[0], a[1], a[2]);
            case 4: return ((delegate* unmanaged<nint, nint, nint, nint, int>)f)(a[0], a[1], a[2], a[3]);
            case 5: return ((delegate* unmanaged<nint, nint, nint, nint, nint, int>)f)(a[0], a[1], a[2], a[3], a[4]);
            case 6: return ((delegate* unmanaged<nint, nint, nint, nint, nint, nint, int>)f)(a[0], a[1], a[2], a[3], a[4], a[5]);
            case 7: return ((delegate* unmanaged<nint, nint, nint, nint, nint, nint, nint, int>)f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
            case 8: return ((delegate* unmanaged<nint, nint, nint, nint, nint, nint, nint, nint, int>)f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
            case 9: return ((delegate* unmanaged<nint, nint, nint, nint, nint, nint, nint, nint, nint, int>)f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]);
            default: throw new System.ArgumentException($"nextssl: {a.Length} arguments are not supported");
        }
    }
}
