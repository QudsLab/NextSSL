# Smoke test: ruby -Ilib test.rb
require 'nextssl'
h = NextSSL.digest('sha3-256', 'abc').unpack1('H*')
abort "sha3: #{h}" unless h == '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532'
pk, sk = NextSSL.call('kem_keygen', 'ml-kem-768', nil)
ct, ss = NextSSL.call('kem_encaps', 'ml-kem-768', nil, pk)
abort 'ml-kem: differ' unless NextSSL.call('kem_decaps', 'ml-kem-768', nil, sk, ct) == [ss] && ss.bytesize == 32
x, = NextSSL.call('xof', 'shake256', nil, '', 5000)
abort 'shake256' unless x.bytesize == 5000 && x.unpack1('H*').start_with?('46b9dd2b0ba88d13233b3feb743eeb24')
begin
  NextSSL.digest('no-such-algorithm', '')
  abort 'no error'
rescue NextSSL::Error => e
  abort "message: #{e.message}" if e.code.zero?
end
[-> { NextSSL.digest("sha3-256\0x", '') }, -> { NextSSL.call('hash_with', 'sha3-256') }].each do |bad|
  bad.call
  abort 'bad argument accepted'
rescue ArgumentError
  nil
end
puts "ruby ok: #{NextSSL::VERSION} #{pk.bytesize} #{NextSSL.algorithms.size} algorithms"
