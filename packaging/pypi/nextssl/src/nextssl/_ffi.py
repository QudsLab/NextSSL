"""Generic ctypes calls into the NextSSL C ABI (include/nextssl.h; docs/bindings/c-abi.md)."""
import ctypes
import threading

from . import _abi, _native

ERR_BAD_OUTPUT_LEN = 10


class NextsslError(Exception):
    """A NextSSL call returned a non-zero code."""

    def __init__(self, code, message):
        super().__init__(f'nextssl error {code}: {message}')
        self.code = code


class _In(ctypes.Structure):
    _fields_ = [('ptr', ctypes.c_void_p), ('len', ctypes.c_size_t)]


class _Out(ctypes.Structure):
    _fields_ = [('ptr', ctypes.c_void_p), ('cap', ctypes.c_size_t), ('len', ctypes.c_size_t)]


_SCALAR = {'U64': ctypes.c_uint64, 'Z': ctypes.c_size_t, 'U32': ctypes.c_uint32, 'U16': ctypes.c_uint16,
           'I32': ctypes.c_int32}
_POINTER = {'P64': ctypes.c_uint64, 'P32': ctypes.c_uint32, 'PZ': ctypes.c_size_t}
_ARGTYPE = {'S': ctypes.c_char_p, 'I': ctypes.POINTER(_In), 'O': ctypes.POINTER(_Out), 'PTR': ctypes.c_void_p,
            **_SCALAR, **{k: ctypes.POINTER(v) for k, v in _POINTER.items()}}

_lock = threading.Lock()
_libs = {}


class Library:
    """One loaded native library (main, or copyleft with every GPL/LGPL algorithm too)."""

    def __init__(self, path):
        self.path = str(path)
        self._dll = ctypes.CDLL(self.path)
        self._dll.nextssl_error_message.restype = ctypes.c_char_p
        self._dll.nextssl_error_message.argtypes = [ctypes.c_int32]
        self._fns = {}

    def _fn(self, name):
        f = self._fns.get(name)
        if f is None:
            if name not in _abi.SIGNATURES:
                raise AttributeError(f'unknown function nextssl_{name}')
            f = getattr(self._dll, 'nextssl_' + name)
            f.argtypes = [_ARGTYPE[c] for c in _abi.SIGNATURES[name]]
            f.restype = ctypes.c_uint32 if name == 'abi_version' else ctypes.c_int32
            self._fns[name] = f
        return f

    def error_message(self, code):
        return (self._dll.nextssl_error_message(code) or b'').decode('utf-8', 'replace')

    def call(self, name, *args):
        """Call nextssl_<name>. Inputs follow the C signature in order: str (or None) for `const char*`,
        bytes for inputs, int for scalars. Returns the outputs (bytes for buffers, int for out-values) as a
        tuple in signature order. Raises NextsslError on a non-zero return code."""
        fn = self._fn(name)
        codes = _abi.SIGNATURES[name]
        n_in = sum(1 for c in codes if c in ('S', 'I', 'PTR') or c in _SCALAR)
        if len(args) != n_in:
            raise TypeError(f'nextssl_{name} takes {n_in} input argument(s), got {len(args)}')
        caps = None
        for _ in range(2):
            argv, outs, keep = [], [], []
            it = iter(args)
            oi = 0
            for c in codes:
                if c == 'S':
                    v = next(it)
                    argv.append(None if v is None else str(v).encode('utf-8'))
                elif c == 'I':
                    v = next(it)
                    b = bytes(v or b'')
                    buf = ctypes.create_string_buffer(b, len(b)) if b else None
                    keep.append(buf)
                    s = _In(ctypes.cast(buf, ctypes.c_void_p) if buf is not None else None, len(b))
                    keep.append(s)
                    argv.append(ctypes.byref(s))
                elif c == 'O':
                    cap = caps[oi] if caps else 4096
                    oi += 1
                    buf = ctypes.create_string_buffer(max(cap, 1))
                    s = _Out(ctypes.cast(buf, ctypes.c_void_p), cap, 0)
                    keep += [buf, s]
                    outs.append(('O', s, buf))
                    argv.append(ctypes.byref(s))
                elif c in _POINTER:
                    v = _POINTER[c](0)
                    outs.append((c, v, None))
                    argv.append(ctypes.byref(v))
                elif c == 'PTR':
                    argv.append(next(it))
                else:
                    argv.append(int(next(it)))
            rc = fn(*argv)
            if name == 'abi_version':
                return rc
            if rc == ERR_BAD_OUTPUT_LEN and caps is None:
                caps = [max(s.len, s.cap) for k, s, _ in outs if k == 'O']
                continue
            if rc != 0:
                raise NextsslError(rc, self.error_message(rc))
            res = []
            for k, s, buf in outs:
                res.append(ctypes.string_at(buf, s.len) if k == 'O' else s.value)
            return tuple(res)
        raise NextsslError(ERR_BAD_OUTPUT_LEN, self.error_message(ERR_BAD_OUTPUT_LEN))


def library(copyleft=False):
    """The process-wide Library (downloaded and verified on first use)."""
    with _lock:
        lib = _libs.get(copyleft)
        if lib is None:
            lib = _libs[copyleft] = Library(_native.library_path(copyleft))
        return lib
