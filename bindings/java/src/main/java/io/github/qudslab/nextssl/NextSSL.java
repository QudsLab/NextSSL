package io.github.qudslab.nextssl;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.foreign.AddressLayout;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * NextSSL (Next Superset Security Library): an open, programmable archive of cryptographic algorithms, post-quantum
 * first. Every C function nextssl_&lt;name&gt; is {@code call("<name>", ...)}: String (or null) for const char*, byte[]
 * for inputs, Integer or Long for scalars; outputs come back in order (byte[] for buffers, Long for out-values).
 *
 * <p>Early development: not audited, not for production.
 */
public final class NextSSL {
    private static final int ERR_BAD_OUTPUT_LEN = 10;
    /** A session step consumes its handle on the C side: 1 MiB up front, never retried. */
    private static final long SESSION_OUT_CAP = 1L << 20;
    private static final java.util.Set<String> NO_RETRY = java.util.Set.of(
            "root_pake_start", "root_pake_step", "root_threshold_start", "root_threshold_step");
    private static final AddressLayout PTR = ValueLayout.ADDRESS;
    private static final Map<String, MemoryLayout> SCALARS = Map.of("U64", ValueLayout.JAVA_LONG, "Z", ValueLayout.JAVA_LONG,
            "U32", ValueLayout.JAVA_INT, "U16", ValueLayout.JAVA_SHORT);
    private static NextSSL main;
    private static NextSSL copyleft;

    private final SymbolLookup symbols;
    private final Map<String, MethodHandle> functions = new ConcurrentHashMap<>();

    private NextSSL(boolean withCopyleft) throws IOException {
        symbols = SymbolLookup.libraryLookup(NativeFiles.library(withCopyleft), Arena.global());
    }

    /**
     * The NextSSL release of this package.
     *
     * @return the version
     */
    public static String version() {
        return Abi.VERSION;
    }

    /**
     * The main library (downloaded from the GitHub release and checked against SHA256SUMS on first use).
     *
     * @return the process-wide instance
     */
    public static synchronized NextSSL load() {
        if (main == null) {
            main = open(false);
        }
        return main;
    }

    /**
     * The library that also holds the GPL/LGPL algorithms.
     *
     * @return the process-wide instance
     */
    public static synchronized NextSSL loadCopyleft() {
        if (copyleft == null) {
            copyleft = open(true);
        }
        return copyleft;
    }

    private static NextSSL open(boolean withCopyleft) {
        try {
            return new NextSSL(withCopyleft);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Digest of data with a safe/standard hash algorithm.
     *
     * @param alg algorithm id, for example "sha3-256"
     * @param data the message
     * @return the digest
     */
    public byte[] hash(String alg, byte[] data) {
        return (byte[]) call("hash_with", alg, null, data).getFirst();
    }

    /**
     * Every algorithm of this library as JSON text (id, kind, tier, sizes).
     *
     * @param kind one kind, or null for all
     * @return the JSON text
     */
    public String algorithmsJson(String kind) {
        return new String((byte[]) call("algorithms_json", kind).getFirst(), StandardCharsets.UTF_8);
    }

    /**
     * Calls nextssl_&lt;name&gt;.
     *
     * @param name C function name without the prefix nextssl_
     * @param args the inputs in signature order, without the outputs
     * @return the outputs in signature order
     * @throws NextSSLException when the function returns an error code
     */
    public List<Object> call(String name, Object... args) {
        String[] codes = Abi.SIGNATURES.get(name);
        if (codes == null) {
            throw new IllegalArgumentException("nextssl: unknown function nextssl_" + name);
        }
        Object[] given = args == null ? new Object[] {null} : args;
        long inputs = Arrays.stream(codes).filter(c -> !isOutput(c)).count();
        if (given.length != inputs) {
            throw new IllegalArgumentException("nextssl_" + name + ": " + given.length + " argument(s) given, " + inputs + " expected");
        }
        MethodHandle fn = functions.computeIfAbsent(name, n -> bind(n, codes));
        long[] caps = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            List<MemorySegment> memory = new ArrayList<>();
            try (Arena arena = Arena.ofConfined()) {
                try {
                    List<Object> argv = new ArrayList<>();
                    List<MemorySegment[]> outs = new ArrayList<>();
                    int rc = attempt(name, fn, codes, given, caps, new Memory(arena, memory), argv, outs);
                    if (name.equals("abi_version")) {
                        return List.of((long) rc);
                    }
                    if (rc == 0) {
                        return results(codes, outs);
                    }
                    if (rc != ERR_BAD_OUTPUT_LEN || caps != null || NO_RETRY.contains(name)) {
                        throw new NextSSLException(rc, message(rc));
                    }
                    caps = outs.stream().filter(o -> o[1] != null)
                            .mapToLong(o -> Math.max(o[0].get(ValueLayout.JAVA_LONG, 8), o[0].get(ValueLayout.JAVA_LONG, 16))).toArray();
                } finally {
                    memory.forEach(m -> m.fill((byte) 0));
                }
            }
        }
        throw new NextSSLException(ERR_BAD_OUTPUT_LEN, "output buffer too small");
    }

    /** Allocations of one call, remembered so that they are wiped before they are released. */
    private record Memory(Arena arena, List<MemorySegment> all) {
        MemorySegment of(long size) {
            MemorySegment m = arena.allocate(Math.max(size, 1), 8);
            all.add(m);
            return m;
        }

        MemorySegment of(byte[] bytes, int extra) {
            MemorySegment m = of((long) bytes.length + extra);
            MemorySegment.copy(bytes, 0, m, ValueLayout.JAVA_BYTE, 0, bytes.length);
            return m;
        }
    }

    private static boolean isOutput(String code) {
        return code.equals("O") || code.startsWith("P");
    }

    private MethodHandle bind(String name, String[] codes) {
        MemoryLayout[] types = Arrays.stream(codes).map(c -> SCALARS.getOrDefault(c, PTR)).toArray(MemoryLayout[]::new);
        return handle(name, FunctionDescriptor.of(ValueLayout.JAVA_INT, types));
    }

    private MethodHandle handle(String name, FunctionDescriptor type) {
        MemorySegment symbol = symbols.find("nextssl_" + name)
                .orElseThrow(() -> new UnsatisfiedLinkError("nextssl: this library has no nextssl_" + name));
        return Linker.nativeLinker().downcallHandle(symbol, type);
    }

    private static int attempt(String name, MethodHandle fn, String[] codes, Object[] args, long[] caps, Memory memory,
            List<Object> argv, List<MemorySegment[]> outs) {
        int next = 0;
        int buffers = 0;
        for (String code : codes) {
            switch (code) {
                case "S" -> argv.add(string(name, args[next++], memory));
                case "I" -> argv.add(input(name, args[next++], memory));
                case "O" -> {
                    long cap = caps != null ? caps[buffers] : NO_RETRY.contains(name) ? SESSION_OUT_CAP : 4096;
                    buffers++;
                    MemorySegment buf = memory.of(cap);
                    MemorySegment out = memory.of(24);
                    out.set(PTR, 0, buf);
                    out.set(ValueLayout.JAVA_LONG, 8, cap);
                    out.set(ValueLayout.JAVA_LONG, 16, 0);
                    outs.add(new MemorySegment[] {out, buf});
                    argv.add(out);
                }
                case "P64", "P32", "PZ" -> {
                    MemorySegment p = memory.of(8);
                    outs.add(new MemorySegment[] {p, null});
                    argv.add(p);
                }
                default -> argv.add(scalar(name, args[next++], code));
            }
        }
        try {
            return (int) fn.invokeWithArguments(argv);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable e) {
            throw new IllegalStateException(e);
        }
    }

    private static MemorySegment string(String name, Object value, Memory memory) {
        if (value == null) {
            return MemorySegment.NULL;
        }
        if (!(value instanceof String s)) {
            throw new IllegalArgumentException("nextssl_" + name + ": String or null expected, got " + value.getClass().getName());
        }
        if (s.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("nextssl_" + name + ": a string argument contains a NUL character");
        }
        return memory.of(s.getBytes(StandardCharsets.UTF_8), 1);
    }

    private static MemorySegment input(String name, Object value, Memory memory) {
        if (value != null && !(value instanceof byte[])) {
            throw new IllegalArgumentException("nextssl_" + name + ": byte[] expected, got " + value.getClass().getName());
        }
        byte[] bytes = value == null ? new byte[0] : (byte[]) value;
        MemorySegment in = memory.of(16);
        in.set(PTR, 0, bytes.length == 0 ? MemorySegment.NULL : memory.of(bytes, 0));
        in.set(ValueLayout.JAVA_LONG, 8, bytes.length);
        return in;
    }

    private static Object scalar(String name, Object value, String code) {
        if (!(value instanceof Integer || value instanceof Long)) {
            throw new IllegalArgumentException("nextssl_" + name + ": Integer or Long expected");
        }
        long v = ((Number) value).longValue();
        // 64-bit values are passed as they are: a handle above Long.MAX_VALUE is a negative long in Java.
        if (code.equals("U32") && (v < 0 || v > 0xFFFF_FFFFL) || code.equals("U16") && (v < 0 || v > 0xFFFF)
                || code.equals("Z") && v < 0) {
            throw new IllegalArgumentException("nextssl_" + name + ": " + v + " is out of range");
        }
        return switch (code) {
            case "U32" -> (Object) (int) v;
            case "U16" -> (Object) (short) v;
            default -> (Object) v;
        };
    }

    private static List<Object> results(String[] codes, List<MemorySegment[]> outs) {
        List<Object> res = new ArrayList<>();
        int i = 0;
        for (String code : codes) {
            if (isOutput(code)) {
                MemorySegment[] o = outs.get(i++);
                res.add(switch (code) {
                    case "O" -> o[1].asSlice(0, o[0].get(ValueLayout.JAVA_LONG, 16)).toArray(ValueLayout.JAVA_BYTE);
                    case "P32" -> Integer.toUnsignedLong(o[0].get(ValueLayout.JAVA_INT, 0));
                    default -> o[0].get(ValueLayout.JAVA_LONG, 0);
                });
            }
        }
        return res;
    }

    private String message(int rc) {
        try {
            MethodHandle h = functions.computeIfAbsent("error_message", n -> handle(n,
                    FunctionDescriptor.of(PTR.withTargetLayout(MemoryLayout.sequenceLayout(4096, ValueLayout.JAVA_BYTE)), ValueLayout.JAVA_INT)));
            MemorySegment text = (MemorySegment) h.invokeWithArguments(rc);
            return text.address() == 0 ? "unknown" : text.getString(0);
        } catch (Throwable e) {
            return "unknown (" + e + ")";
        }
    }
}
