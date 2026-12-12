package io.github.qudslab.nextssl;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/** The generated ABI table (abi.txt). */
final class Abi {
    static final String VERSION;
    static final String RELEASE_URL;
    static final Map<String, String[]> SIGNATURES;

    static {
        String version = null;
        String url = null;
        Map<String, String[]> sigs = new HashMap<>();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(
                Objects.requireNonNull(Abi.class.getResourceAsStream("abi.txt"), "abi.txt"), StandardCharsets.UTF_8))) {
            for (String line; (line = r.readLine()) != null;) {
                String[] f = line.split(" ");
                switch (f[0]) {
                    case "version" -> version = f[1];
                    case "release_url" -> url = f[1];
                    case "fn" -> sigs.put(f[1], Arrays.copyOfRange(f, 2, f.length));
                    default -> { }
                }
            }
        } catch (IOException e) {
            throw new ExceptionInInitializerError(e);
        }
        VERSION = Objects.requireNonNull(version);
        RELEASE_URL = Objects.requireNonNull(url);
        SIGNATURES = Map.copyOf(sigs);
    }

    private Abi() {}
}
