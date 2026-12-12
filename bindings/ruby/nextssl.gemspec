abi = File.read(File.join(__dir__, 'lib/nextssl/abi.txt'))

Gem::Specification.new do |s|
  s.name = 'nextssl'
  s.version = abi[/^version (\S+)/, 1]
  s.summary = 'NextSSL (Next Superset Security Library): open archive of cryptographic algorithms, post-quantum first'
  s.description = 'Calls the NextSSL C ABI through Fiddle. On first use the native library of the same release is ' \
                  'downloaded from the GitHub release and checked against its SHA256SUMS. Early development, not audited.'
  s.authors = ['QudsLab']
  s.license = 'Apache-2.0'
  s.homepage = 'https://github.com/QudsLab/NextSSL'
  s.metadata = {
    'source_code_uri' => 'https://github.com/QudsLab/NextSSL/tree/main/bindings/ruby',
    'bug_tracker_uri' => 'https://github.com/QudsLab/NextSSL/issues',
    'rubygems_mfa_required' => 'true'
  }
  s.required_ruby_version = '>= 3.0'
  s.files = ['lib/nextssl.rb', 'lib/nextssl/abi.txt', 'README.md', 'LICENSE']
  s.add_dependency 'fiddle', '>= 1.0'
end
