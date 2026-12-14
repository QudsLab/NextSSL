// Package nextssl is the Go binding of NextSSL (Next Superset Security Library): an open, programmable archive
// of cryptographic algorithms, post-quantum first. It loads the NextSSL native library of the same release
// (downloaded once from the GitHub release and checked against its SHA256SUMS) without cgo, and calls its C ABI.
//
//	pk, sk, _ := ...
//	out, err := nextssl.Call("kem_keygen", "ml-kem-768", nil)  // out[0] = pk, out[1] = sk
//
// Every C function nextssl_<name> is reachable as Call("<name>", ...): string (or nil) for const char*,
// []byte for inputs, integers for scalars. Outputs come back in order: []byte for buffers, uint64 for
// out-values. Early development: not audited, not for production.
package nextssl

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

//go:embed abi.json
var abiJSON []byte

var abi struct {
	Version    string              `json:"version"`
	ReleaseURL string              `json:"release_url"`
	Signatures map[string][]string `json:"signatures"`
}

func init() {
	if err := json.Unmarshal(abiJSON, &abi); err != nil {
		panic("nextssl: bad embedded abi.json: " + err.Error())
	}
}

// Version is the NextSSL release this package belongs to.
func Version() string { return abi.Version }

const errBadOutputLen = 10

// sessionOutCap is the output buffer for calls in noRetry (1 MiB).
const sessionOutCap = 1 << 20

// noRetry lists calls whose state is consumed even when the output buffer is too small.
var noRetry = map[string]bool{
	"root_pake_start": true, "root_pake_step": true,
	"root_threshold_start": true, "root_threshold_step": true,
}

// Error is a non-zero return code of a NextSSL call.
type Error struct {
	Code    int32
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("nextssl error %d: %s", e.Code, e.Message) }

type cIn struct {
	ptr unsafe.Pointer
	len uintptr
}

type cOut struct {
	ptr unsafe.Pointer
	cap uintptr
	len uintptr
}

// Library is one loaded native library.
type Library struct {
	h   uintptr
	mu  sync.Mutex
	fns map[string]uintptr
}

var (
	libMu sync.Mutex
	libs  = map[bool]*Library{}
)

// Load returns the process-wide library (copyleft = the one that also holds the GPL/LGPL algorithms).
func Load(copyleft bool) (*Library, error) {
	libMu.Lock()
	defer libMu.Unlock()
	if l := libs[copyleft]; l != nil {
		return l, nil
	}
	path, err := LibraryPath(copyleft)
	if err != nil {
		return nil, err
	}
	h, err := dlopen(path)
	if err != nil {
		return nil, fmt.Errorf("nextssl: loading %s: %w", path, err)
	}
	l := &Library{h: h, fns: map[string]uintptr{}}
	libs[copyleft] = l
	return l, nil
}

func (l *Library) sym(name string) (uintptr, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f, ok := l.fns[name]; ok {
		return f, nil
	}
	f, err := dlsym(l.h, "nextssl_"+name)
	if err != nil {
		return 0, fmt.Errorf("nextssl: no symbol nextssl_%s: %w", name, err)
	}
	l.fns[name] = f
	return f, nil
}

// ErrorMessage is the text of a NextSSL return code.
func (l *Library) ErrorMessage(code int32) string {
	f, err := l.sym("error_message")
	if err != nil {
		return ""
	}
	p, _, _ := purego.SyscallN(f, uintptr(code))
	if p == 0 {
		return ""
	}
	// p is a static NUL-terminated string owned by the library (never moved or freed): reinterpret the word
	// as a pointer without a uintptr -> unsafe.Pointer conversion, which vet rejects.
	base := *(*unsafe.Pointer)(unsafe.Pointer(&p))
	var b []byte
	for i := uintptr(0); ; i++ {
		c := *(*byte)(unsafe.Add(base, i))
		if c == 0 {
			break
		}
		b = append(b, c)
	}
	return string(b)
}

func toUintptr(v any, code string) (uintptr, error) {
	var n uint64
	neg := false
	switch x := v.(type) {
	case int:
		n, neg = uint64(x), x < 0
	case int32:
		n, neg = uint64(x), x < 0
	case int64:
		n, neg = uint64(x), x < 0
	case uint:
		n = uint64(x)
	case uint16:
		n = uint64(x)
	case uint32:
		n = uint64(x)
	case uint64:
		n = x
	case uintptr:
		n = uint64(x)
	default:
		return 0, fmt.Errorf("nextssl: expected an integer, got %T", v)
	}
	// Range-check against the C parameter type, so a value never wraps silently.
	switch code {
	case "I32":
		if x := int64(n); x < math.MinInt32 || x > math.MaxInt32 {
			return 0, fmt.Errorf("nextssl: %v out of range for int32", v)
		}
		return uintptr(uint32(int32(int64(n)))), nil
	case "U16":
		if neg || n > math.MaxUint16 {
			return 0, fmt.Errorf("nextssl: %v out of range for uint16", v)
		}
	case "U32":
		if neg || n > math.MaxUint32 {
			return 0, fmt.Errorf("nextssl: %v out of range for uint32", v)
		}
	default:
		if neg || uint64(uintptr(n)) != n {
			return 0, fmt.Errorf("nextssl: %v out of range for %s", v, code)
		}
	}
	return uintptr(n), nil
}

// Call calls nextssl_<name> (see the package documentation for the argument and result conventions).
func (l *Library) Call(name string, args ...any) ([]any, error) {
	codes, ok := abi.Signatures[name]
	if !ok {
		return nil, fmt.Errorf("nextssl: unknown function nextssl_%s", name)
	}
	f, err := l.sym(name)
	if err != nil {
		return nil, err
	}
	var caps []uintptr
	// A session step consumes its handle on the C side, so it cannot be retried with a
	// bigger buffer: it gets a large buffer up front and too small is an error.
	oneShot := noRetry[name]
	for attempt := 0; attempt < 2; attempt++ {
		var (
			argv []uintptr
			keep []any
			outs []any
			oi   int
			ai   int
		)
		next := func() (any, error) {
			if ai >= len(args) {
				return nil, fmt.Errorf("nextssl_%s: too few arguments", name)
			}
			ai++
			return args[ai-1], nil
		}
		for _, c := range codes {
			switch c {
			case "S":
				v, err := next()
				if err != nil {
					return nil, err
				}
				if v == nil {
					argv = append(argv, 0)
					continue
				}
				s, ok := v.(string)
				if !ok {
					return nil, fmt.Errorf("nextssl_%s: expected string or nil, got %T", name, v)
				}
				if strings.IndexByte(s, 0) >= 0 {
					return nil, fmt.Errorf("nextssl_%s: string argument contains a NUL byte", name)
				}
				b := append([]byte(s), 0)
				keep = append(keep, b)
				argv = append(argv, uintptr(unsafe.Pointer(&b[0])))
			case "I":
				v, err := next()
				if err != nil {
					return nil, err
				}
				var b []byte
				if v != nil {
					if b, ok = v.([]byte); !ok {
						return nil, fmt.Errorf("nextssl_%s: expected []byte, got %T", name, v)
					}
				}
				in := &cIn{len: uintptr(len(b))}
				if len(b) > 0 {
					in.ptr = unsafe.Pointer(&b[0])
				}
				keep = append(keep, b, in)
				argv = append(argv, uintptr(unsafe.Pointer(in)))
			case "O":
				cp := uintptr(4096)
				if oneShot {
					cp = sessionOutCap
				}
				if caps != nil {
					cp = caps[oi]
				}
				oi++
				buf := make([]byte, cp+1)
				o := &cOut{ptr: unsafe.Pointer(&buf[0]), cap: cp}
				keep = append(keep, buf)
				outs = append(outs, o)
				argv = append(argv, uintptr(unsafe.Pointer(o)))
			case "P64", "P32", "PZ":
				p := new(uint64)
				outs = append(outs, p)
				argv = append(argv, uintptr(unsafe.Pointer(p)))
			default:
				v, err := next()
				if err != nil {
					return nil, err
				}
				u, err := toUintptr(v, c)
				if err != nil {
					return nil, err
				}
				argv = append(argv, u)
			}
		}
		if ai != len(args) {
			return nil, fmt.Errorf("nextssl_%s: %d argument(s) given, %d used", name, len(args), ai)
		}
		r1, _, _ := purego.SyscallN(f, argv...)
		runtime.KeepAlive(keep)
		// Outputs can be keys or shared secrets: the C-visible buffers are wiped once copied.
		wipe := func() {
			for _, o := range outs {
				if x, ok := o.(*cOut); ok {
					clear(unsafe.Slice((*byte)(x.ptr), x.cap+1))
				}
			}
		}
		if name == "abi_version" {
			return []any{uint64(uint32(r1))}, nil
		}
		rc := int32(uint32(r1))
		if rc == errBadOutputLen && caps == nil && !oneShot {
			for _, o := range outs {
				if b, ok := o.(*cOut); ok {
					caps = append(caps, max(b.len, b.cap))
				}
			}
			wipe()
			continue
		}
		if rc != 0 {
			wipe()
			return nil, &Error{rc, l.ErrorMessage(rc)}
		}
		res := make([]any, 0, len(outs))
		for _, o := range outs {
			switch x := o.(type) {
			case *cOut:
				res = append(res, append([]byte(nil), unsafe.Slice((*byte)(x.ptr), x.len)...))
			case *uint64:
				res = append(res, *x)
			}
		}
		wipe()
		runtime.KeepAlive(outs)
		return res, nil
	}
	return nil, &Error{errBadOutputLen, l.ErrorMessage(errBadOutputLen)}
}

// Call calls nextssl_<name> on the main library.
func Call(name string, args ...any) ([]any, error) {
	l, err := Load(false)
	if err != nil {
		return nil, err
	}
	return l.Call(name, args...)
}

// Hash is the digest of data with a safe/standard hash algorithm.
func Hash(alg string, data []byte) ([]byte, error) {
	r, err := Call("hash_with", alg, nil, data)
	if err != nil {
		return nil, err
	}
	return r[0].([]byte), nil
}

// Algorithms lists every algorithm of the main library.
func Algorithms() ([]map[string]any, error) {
	r, err := Call("algorithms_json", nil)
	if err != nil {
		return nil, err
	}
	var v struct {
		Algorithms []map[string]any `json:"algorithms"`
	}
	if err := json.Unmarshal(r[0].([]byte), &v); err != nil {
		return nil, err
	}
	return v.Algorithms, nil
}
