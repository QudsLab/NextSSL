# Key container fixtures (OpenSSL 3.5.6)

Test-only keys, made once with OpenSSL 3.5.6 (7 Apr 2026) and read by `crates/nextssl/tests/keyfmt.rs`:

    openssl genpkey -algorithm <ALG> -out <id>.pem
    openssl pkey -in <id>.pem -pubout -outform DER -out <id>.pub.der
    openssl pkey -in <id>.pem [-provparam ml-dsa.output_formats=seed-only |
                               -provparam ml-kem.output_formats=priv-only] -outform DER -out <id>.ours.der
    # X25519 / X448 only: a second key and the shared secret
    openssl pkey -in <id>.peer.pem -pubout -outform DER -out <id>.peer.pub.der
    openssl pkeyutl -derive -inkey <id>.pem -peerkey <id>.peer.pem -out <id>.ss.bin

These keys protect nothing; never use them outside tests.
