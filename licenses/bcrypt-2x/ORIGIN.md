# ORIGIN: bcrypt-2x

- URL: https://www.openwall.com/crypt/crypt_blowfish-1.3.tar.gz
- sha256: 83fa01fca6996fe8d882b7f8e9ba0305a5664936100b01481ea3c6a8ce8d72fd (local copy retrieved earlier for crate bcrypt KATs)
- files: crypt_blowfish.c, crypt_blowfish.h (byte-identical); LICENSE = the header comment of crypt_blowfish.c
- license: public domain, with a permissive fallback (file header); algo.toml NOASSERTION
- KAT: wrapper.c table tests[][3], the $2x$ entries
