/* NextSSL compat (not upstream): the SUPERCOP package keeps this file in an AES/ directory; the import copied it flat.
 * Angle brackets: found through the include path, whose first entry is the patched upstream tree (build.rs up()),
 * so upstream.patches applies here too (CI run 48613292059: the relative path read the unpatched file). */
#include <aes.c>
