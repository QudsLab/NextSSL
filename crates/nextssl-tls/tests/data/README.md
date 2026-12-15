Test-only certificates for nextssl-tls (never use them for anything else). Made with OpenSSL 3.5.6:

    openssl genpkey -algorithm ML-DSA-<n> -out ca.key            (deleted after signing)
    openssl req -x509 -new -key ca.key -subj "/CN=NextSSL test CA ML-DSA-<n>" -days 36500 \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out ca<n>.pem
    openssl genpkey -algorithm ML-DSA-<n> -out server<n>.key     (PKCS#8, RFC 9881 `both` form: seed + expanded)
    openssl req -new -key server<n>.key -subj "/CN=localhost" -out s.csr
    openssl x509 -req -in s.csr -CA ca<n>.pem -CAkey ca.key -days 36500 -out server<n>.pem -extfile ee.cnf

ee.cnf: basicConstraints=critical,CA:FALSE; keyUsage=critical,digitalSignature;
extendedKeyUsage=serverAuth,clientAuth; subjectAltName=DNS:localhost,IP:127.0.0.1
