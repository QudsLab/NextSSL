package io.github.qudslab.nextssl;

import java.io.BufferedInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Set;
import java.util.zip.GZIPInputStream;

/** Finds the native library of this release, downloading and checking it on first use. */
final class NativeFiles {
    private static final Set<String> PLATFORMS =
            Set.of("linux-x64", "linux-arm64", "windows-x64", "windows-arm64", "macos-arm64");

    private NativeFiles() {}

    static String platform() {
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        String cpu = System.getProperty("os.arch").toLowerCase(Locale.ROOT);
        String o = os.startsWith("windows") ? "windows" : os.startsWith("mac") ? "macos" : os.startsWith("linux") ? "linux" : os;
        String c = switch (cpu) {
            case "amd64", "x86_64" -> "x64";
            case "aarch64", "arm64" -> "arm64";
            default -> cpu;
        };
        String name = o + "-" + c;
        if (!PLATFORMS.contains(name)) {
            throw new UnsupportedOperationException("nextssl " + Abi.VERSION + ": no prebuilt library for " + name);
        }
        return name;
    }

    private static Path cacheDir(String platform) {
        String env = System.getenv("NEXTSSL_CACHE");
        if (env != null && !env.isEmpty()) {
            return Path.of(env);
        }
        String home = System.getProperty("user.home");
        if (platform.startsWith("windows")) {
            String local = System.getenv("LOCALAPPDATA");
            return Path.of(local != null ? local : System.getProperty("java.io.tmpdir"), "nextssl");
        }
        if (platform.startsWith("macos")) {
            return Path.of(home, "Library", "Caches", "nextssl");
        }
        String xdg = System.getenv("XDG_CACHE_HOME");
        return xdg != null && !xdg.isEmpty() ? Path.of(xdg, "nextssl") : Path.of(home, ".cache", "nextssl");
    }

    static Path library(boolean copyleft) throws IOException {
        String env = System.getenv("NEXTSSL_LIBRARY");
        if (env != null && !env.isEmpty()) {
            return Path.of(env).toAbsolutePath();
        }
        String platform = platform();
        String key = copyleft ? platform + "-copyleft" : platform;
        String lib = platform.startsWith("windows") ? "nextssl_ffi.dll"
                : platform.startsWith("macos") ? "libnextssl_ffi.dylib" : "libnextssl_ffi.so";
        Path dest = cacheDir(platform).resolve(Abi.VERSION).resolve(key).toAbsolutePath();
        if (!Files.isRegularFile(dest.resolve("VERIFIED"))) {
            fetch(key, lib, dest);
        }
        return dest.resolve(lib);
    }

    private static void fetch(String key, String lib, Path dest) throws IOException {
        String archive = "nextssl-" + Abi.VERSION + "-" + key + ".tar.gz";
        Files.createDirectories(dest);
        Path tmp = Files.createTempFile(dest, "download", ".tar.gz");
        try (HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL)
                .connectTimeout(Duration.ofSeconds(30)).build()) {
            String sums = get(http, "SHA256SUMS", HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            String want = null;
            for (String line : sums.split("\n")) {
                String[] f = line.trim().split("\\s+");
                if (f.length == 2 && (f[1].equals(archive) || f[1].equals("*" + archive))) {
                    want = f[0];
                }
            }
            if (want == null) {
                throw new IOException("nextssl: " + archive + " is not in the release's SHA256SUMS");
            }
            get(http, archive, HttpResponse.BodyHandlers.ofFile(tmp));
            String got = sha256(tmp);
            if (!got.equals(want)) {
                throw new IOException("nextssl: " + archive + " has SHA-256 " + got + ", expected " + want);
            }
            if (!unpack(tmp, dest, lib)) {
                throw new IOException("nextssl: " + archive + " holds no " + lib);
            }
            Files.writeString(dest.resolve("VERIFIED"), want + "\n");
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static <T> T get(HttpClient http, String file, HttpResponse.BodyHandler<T> body) throws IOException {
        String url = Abi.RELEASE_URL + "/" + file;
        HttpRequest req = HttpRequest.newBuilder(URI.create(url)).header("User-Agent", "nextssl-java/" + Abi.VERSION).build();
        try {
            HttpResponse<T> res = http.send(req, body);
            if (res.statusCode() != 200) {
                throw new IOException("nextssl: download failed (" + res.statusCode() + "): " + url);
            }
            return res.body();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("nextssl: download interrupted: " + url, e);
        }
    }

    private static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[1 << 20];
            for (int n; (n = in.read(buf)) > 0;) {
                md.update(buf, 0, n);
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** ustar: 512-byte headers, name at 0 (100 bytes), octal size at 124, type at 156. */
    private static boolean unpack(Path archive, Path dest, String lib) throws IOException {
        Set<String> wanted = Set.of(lib, "LICENSE", "BUILD_INFO.txt");
        boolean found = false;
        try (InputStream in = new BufferedInputStream(new GZIPInputStream(Files.newInputStream(archive), 1 << 16), 1 << 20)) {
            for (byte[] h; (h = in.readNBytes(512)).length == 512 && h[0] != 0;) {
                String name = new String(h, 0, 100, StandardCharsets.UTF_8);
                name = name.contains("\0") ? name.substring(0, name.indexOf('\0')) : name;
                long size = Long.parseLong(new String(h, 124, 12, StandardCharsets.US_ASCII).replace('\0', ' ').trim(), 8);
                String base = name.substring(name.lastIndexOf('/') + 1);
                long left = (size + 511) / 512 * 512;
                if ((h[156] == '0' || h[156] == 0) && wanted.contains(base)) {
                    Path part = Files.createTempFile(dest, "part", "");
                    try (var out = Files.newOutputStream(part)) {
                        byte[] buf = new byte[1 << 20];
                        for (long todo = size; todo > 0;) {
                            int n = in.read(buf, 0, (int) Math.min(buf.length, todo));
                            if (n < 0) {
                                throw new EOFException("nextssl: archive is cut off");
                            }
                            out.write(buf, 0, n);
                            todo -= n;
                            left -= n;
                        }
                    }
                    Files.move(part, dest.resolve(base), StandardCopyOption.REPLACE_EXISTING);
                    found |= base.equals(lib);
                }
                in.skipNBytes(left);
            }
        }
        return found;
    }
}
