# ORIGIN: mysql41

- repository: https://github.com/MariaDB/server
- commit: fc4c1ae2a13e4c43458a66374525f21c9f9248e8
- license: GPL-2.0-only (COPYING; sql/password.c header: GPL version 2)
- files: sql/password.c; byte-identical.
- used: my_make_scrambled_password() and get_salt_from_password() (the 4.1+ PASSWORD() / mysql_native_password
  stored hash, SHA1(SHA1(pw)), as its 20 bytes). The rest of the file is compiled but not called.
- not copied: the MariaDB headers password.c includes (mariadb.h, my_sys.h, m_string.h, password.h, mysql.h, my_rnd.h);
  compat/ has small replacements with the types and constants it needs, and compat/stubs.c holds refusing stubs for
  my_rnd_init/my_rnd (3.23 scramble, never called here); compat/sha1_cb.c gives my_sha1/my_sha1_multi their SHA-1
  from RustCrypto sha1 0.10.6 (glue.rs `nextssl__mysql41__sha1`), so no SHA-1 is written here.
