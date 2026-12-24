# ORIGIN: mysql323

- repository: https://github.com/MariaDB/server
- commit: fc4c1ae2a13e4c43458a66374525f21c9f9248e8
- license: GPL-2.0-only (COPYING; sql/password.c header: GPL version 2)
- files: sql/password.c; byte-identical.
- used: hash_password() (the pre-4.1 OLD_PASSWORD hash). The rest of the file is compiled but not called.
- not copied: the MariaDB headers password.c includes (mariadb.h, my_sys.h, m_string.h, password.h, mysql.h, my_rnd.h);
  compat/ has small replacements with the types and constants it needs, and compat/stubs.c holds refusing stubs for
  my_rnd_init/my_rnd/my_sha1/my_sha1_multi (used only by the 4.1 and scramble functions, never called here).
