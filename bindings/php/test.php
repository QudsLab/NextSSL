<?php
// Smoke test: php -d ffi.enable=1 test.php
require __DIR__ . '/src/NextSSLException.php';
require __DIR__ . '/src/NextSSL.php';
use QudsLab\NextSSL\NextSSL;
use QudsLab\NextSSL\NextSSLException;
$h = bin2hex(NextSSL::hash('sha3-256', 'abc'));
if ($h !== '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532') { fwrite(STDERR, "sha3: $h\n"); exit(1); }
[$pk, $sk] = NextSSL::call('kem_keygen', 'ml-kem-768', null);
[$ct, $ss] = NextSSL::call('kem_encaps', 'ml-kem-768', null, $pk);
[$ss2] = NextSSL::call('kem_decaps', 'ml-kem-768', null, $sk, $ct);
if ($ss !== $ss2) { fwrite(STDERR, "ml-kem: differ\n"); exit(1); }
try { NextSSL::hash('no-such-algorithm', ''); fwrite(STDERR, "no error\n"); exit(1); } catch (NextSSLException $e) {}
echo 'php ok: ', NextSSL::version(), ' ', strlen($pk), ' ', count(NextSSL::algorithms()), " algorithms\n";
