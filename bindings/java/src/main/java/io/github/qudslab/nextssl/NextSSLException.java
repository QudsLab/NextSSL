package io.github.qudslab.nextssl;

/** A non-zero return code of a NextSSL call. */
public final class NextSSLException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** The NextSSL return code. */
    private final int code;

    NextSSLException(int code, String message) {
        super("nextssl error " + code + ": " + message);
        this.code = code;
    }

    /**
     * The NextSSL return code.
     *
     * @return the code
     */
    public int code() {
        return code;
    }
}
