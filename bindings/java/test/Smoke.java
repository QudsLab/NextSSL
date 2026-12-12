import io.github.qudslab.nextssl.NextSSL;
import io.github.qudslab.nextssl.NextSSLException;
import java.util.Arrays;
import java.util.HexFormat;

/** Smoke test: java -cp target/classes test/Smoke.java */
public final class Smoke {
    static void check(boolean ok, String what) {
        if (!ok) {
            throw new AssertionError(what);
        }
    }

    public static void main(String[] a) {
        NextSSL n = NextSSL.load();
        check(HexFormat.of().formatHex(n.hash("sha3-256", "abc".getBytes()))
                .equals("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"), "sha3-256");
        var keys = n.call("kem_keygen", "ml-kem-768", null);
        var enc = n.call("kem_encaps", "ml-kem-768", null, keys.get(0));
        var dec = n.call("kem_decaps", "ml-kem-768", null, keys.get(1), enc.get(0));
        check(Arrays.equals((byte[]) enc.get(1), (byte[]) dec.get(0)), "ml-kem-768");
        byte[] x = (byte[]) n.call("xof", "shake256", null, new byte[0], 5000).get(0);
        check(x.length == 5000 && HexFormat.of().formatHex(x).startsWith("46b9dd2b0ba88d13233b3feb743eeb24"), "shake256");
        try {
            n.hash("no-such-algorithm", new byte[0]);
            check(false, "no error");
        } catch (NextSSLException e) {
            check(e.code() != 0, "code");
        }
        for (Runnable bad : new Runnable[] {() -> n.hash("sha3-256\0x", new byte[0]), () -> n.call("hash_with", "sha3-256")}) {
            try {
                bad.run();
                check(false, "bad argument accepted");
            } catch (IllegalArgumentException e) {
                // expected
            }
        }
        System.out.println("java ok: " + NextSSL.version() + " " + ((byte[]) keys.get(0)).length + " "
                + (n.algorithmsJson(null).split("\"id\"").length - 1) + " algorithms");
    }
}
