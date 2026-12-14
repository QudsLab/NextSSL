# frozen_string_literal: true

require 'digest'
require 'fiddle'
require 'fileutils'
require 'json'
require 'net/http'
require 'rbconfig'
require 'rubygems/package'
require 'stringio'
require 'tmpdir'
require 'uri'
require 'zlib'

# NextSSL (Next Superset Security Library) for Ruby: an open, programmable archive of cryptographic algorithms,
# post-quantum first.
#
#   digest = NextSSL.digest('sha3-256', 'abc')
#   pk, sk = NextSSL.call('kem_keygen', 'ml-kem-768', nil)
#
# Every C function nextssl_<name> is NextSSL.call('<name>', ...): String or nil for const char*, binary String
# for inputs, Integer for scalars; outputs come back as an Array in order.
# Early development: not audited, not for production.
module NextSSL
  # A non-zero return code of a NextSSL call.
  class Error < StandardError
    attr_reader :code

    def initialize(code, message)
      @code = code
      super("nextssl error #{code}: #{message}")
    end
  end

  ERR_BAD_OUTPUT_LEN = 10
  # A session step consumes its handle on the C side: 1 MiB up front, never retried.
  SESSION_OUT_CAP = 1 << 20
  NO_RETRY = %w[root_pake_start root_pake_step root_threshold_start root_threshold_step].freeze
  PLATFORMS = %w[linux-x64 linux-arm64 windows-x64 windows-arm64 macos-arm64].freeze
  OUTPUTS = %w[O P64 P32 PZ].freeze
  TYPES = {
    'U64' => -Fiddle::TYPE_LONG_LONG, 'Z' => Fiddle::TYPE_SIZE_T, 'U32' => -Fiddle::TYPE_INT, 'U16' => -Fiddle::TYPE_SHORT
  }.freeze
  BITS = { 'U64' => 64, 'Z' => 64, 'U32' => 32, 'U16' => 16 }.freeze
  SIGNATURES = {}
  LOCK = Mutex.new
  private_constant :OUTPUTS, :TYPES, :BITS, :SIGNATURES, :LOCK, :PLATFORMS, :ERR_BAD_OUTPUT_LEN,
                   :SESSION_OUT_CAP, :NO_RETRY

  File.foreach(File.join(__dir__, 'nextssl', 'abi.txt'), chomp: true) do |line|
    word, name, *codes = line.split
    case word
    when 'version' then VERSION = name.freeze
    when 'release_url' then RELEASE_URL = name.freeze
    when 'fn' then SIGNATURES[name] = codes.freeze
    end
  end
  SIGNATURES.freeze

  class << self
    # Calls nextssl_<name> of the main library.
    def call(name, *args)
      invoke(false, name.to_s, args)
    end

    # Calls nextssl_<name> of the library that also holds the GPL/LGPL algorithms.
    def call_copyleft(name, *args)
      invoke(true, name.to_s, args)
    end

    # Digest of data with a safe/standard hash algorithm (binary String).
    def digest(alg, data, params = nil)
      call('hash_with', alg, params, data).first
    end

    # Every algorithm of the main library, as an Array of Hashes.
    def algorithms(kind = nil)
      JSON.parse(call('algorithms_json', kind).first.force_encoding('UTF-8')).fetch('algorithms')
    end

    def platform_name
      cpu = { 'x86_64' => 'x64', 'x64' => 'x64', 'amd64' => 'x64', 'aarch64' => 'arm64', 'arm64' => 'arm64' }[RbConfig::CONFIG['host_cpu'].downcase]
      os = case RbConfig::CONFIG['host_os']
           when /mswin|mingw/ then 'windows'
           when /darwin/ then 'macos'
           when /linux/ then 'linux'
           end
      name = "#{os}-#{cpu}"
      raise "nextssl #{VERSION}: no prebuilt library for #{RbConfig::CONFIG['host']}" unless PLATFORMS.include?(name)

      name
    end

    def cache_dir
      env = ENV['NEXTSSL_CACHE'].to_s
      return env unless env.empty?

      case platform_name
      when /\Awindows/ then File.join(ENV['LOCALAPPDATA'] || Dir.tmpdir, 'nextssl')
      when /\Amacos/ then File.join(Dir.home, 'Library/Caches/nextssl')
      else File.join(ENV['XDG_CACHE_HOME'] || File.join(Dir.home, '.cache'), 'nextssl')
      end
    end

    # Path of the native library, downloaded and verified on first use (NEXTSSL_LIBRARY overrides it).
    def library_path(copyleft: false)
      env = ENV['NEXTSSL_LIBRARY'].to_s
      return env unless env.empty?

      plat = platform_name
      key = copyleft ? "#{plat}-copyleft" : plat
      lib = { 'windows' => 'nextssl_ffi.dll', 'macos' => 'libnextssl_ffi.dylib', 'linux' => 'libnextssl_ffi.so' }[plat.split('-').first]
      dest = File.join(cache_dir, VERSION, key)
      fetch_library(key, lib, dest) unless File.file?(File.join(dest, 'VERIFIED'))
      File.join(dest, lib)
    end

    private

    def http_get(url, io, redirects = 5)
      raise "nextssl: too many redirects for #{url}" if redirects.zero?

      uri = URI(url)
      raise "nextssl: refusing the address #{url}" unless uri.is_a?(URI::HTTPS)

      Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 30, read_timeout: 600) do |http|
        http.request(Net::HTTP::Get.new(uri, 'User-Agent' => "nextssl-ruby/#{VERSION}")) do |res|
          case res
          when Net::HTTPRedirection then return http_get(URI.join(url, res['location']).to_s, io, redirects - 1)
          when Net::HTTPSuccess then res.read_body { |part| io.write(part) }
          else raise "nextssl: download failed (#{res.code}): #{url}"
          end
        end
      end
    end

    def fetch_library(key, lib, dest)
      archive = "nextssl-#{VERSION}-#{key}.tar.gz"
      sums = StringIO.new
      http_get("#{RELEASE_URL}/SHA256SUMS", sums)
      want = sums.string.each_line.map(&:split).find { |f| f.size == 2 && f[1].delete_prefix('*') == archive }&.first
      raise "nextssl: #{archive} is not in the release's SHA256SUMS" unless want

      FileUtils.mkdir_p(dest)
      tmp = File.join(dest, "download-#{Process.pid}.tar.gz")
      begin
        File.open(tmp, 'wb') { |f| http_get("#{RELEASE_URL}/#{archive}", f) }
        got = Digest::SHA256.file(tmp).hexdigest
        raise "nextssl: #{archive} has SHA-256 #{got}, expected #{want}" unless got == want

        unpack(tmp, dest, lib) or raise "nextssl: #{archive} holds no #{lib}"
      ensure
        FileUtils.rm_f(tmp)
      end
      File.write(File.join(dest, 'VERIFIED'), "#{want}\n")
    end

    def unpack(archive, dest, lib)
      found = false
      Zlib::GzipReader.open(archive) do |gz|
        Gem::Package::TarReader.new(gz).each do |entry|
          base = File.basename(entry.full_name)
          next unless entry.file? && [lib, 'LICENSE', 'BUILD_INFO.txt'].include?(base)

          part = File.join(dest, "#{base}.#{Process.pid}")
          File.open(part, 'wb') { |f| while (chunk = entry.read(1 << 20)) do f.write(chunk) end }
          File.rename(part, File.join(dest, base))
          found ||= base == lib
        end
      end
      found
    end

    def library(copyleft)
      LOCK.synchronize do
        @libraries ||= {}
        @libraries[copyleft] ||= { handle: Fiddle.dlopen(library_path(copyleft: copyleft)), functions: {} }
      end
    end

    def function(copyleft, name, types, result)
      lib = library(copyleft)
      lib[:functions][name] ||= Fiddle::Function.new(lib[:handle]["nextssl_#{name}"], types, result)
    end

    def memory(size)
      ptr = Fiddle::Pointer.malloc([size, 1].max, Fiddle::RUBY_FREE)
      ptr[0, ptr.size] = "\0" * ptr.size
      ptr
    end

    def invoke(copyleft, name, args)
      codes = SIGNATURES[name] or raise ArgumentError, "nextssl: unknown function nextssl_#{name}"
      inputs = codes.count { |c| !OUTPUTS.include?(c) }
      raise ArgumentError, "nextssl_#{name}: #{args.size} argument(s) given, #{inputs} expected" unless args.size == inputs

      fn = function(copyleft, name, codes.map { |c| TYPES.fetch(c, Fiddle::TYPE_VOIDP) }, Fiddle::TYPE_INT)
      caps = nil
      2.times do
        rc, outs, keep = attempt(name, fn, codes, args, caps)
        begin
          return [rc] if name == 'abi_version'
          return outs.map { |kind, ptr, buf| result(kind, ptr, buf) } if rc.zero?

          if rc != ERR_BAD_OUTPUT_LEN || caps || NO_RETRY.include?(name)
            text = function(copyleft, 'error_message', [Fiddle::TYPE_INT], Fiddle::TYPE_VOIDP).call(rc)
            raise Error.new(rc, text.null? ? 'unknown' : text.to_s)
          end
          caps = outs.select { |kind,| kind == 'O' }.map { |_, ptr,| ptr[0, 24].unpack('J3')[1, 2].max }
        ensure
          keep.each { |ptr| ptr[0, ptr.size] = "\0" * ptr.size }
        end
      end
      raise Error.new(ERR_BAD_OUTPUT_LEN, 'output buffer too small')
    end

    def attempt(name, fn, codes, args, caps)
      keep = []
      outs = []
      rest = args.dup
      argv = codes.map do |code|
        case code
        when 'S' then string(name, rest.shift, keep)
        when 'I' then input(name, rest.shift, keep)
        when 'O'
          cap = if caps then caps[outs.count { |kind,| kind == 'O' }]
                elsif NO_RETRY.include?(name) then SESSION_OUT_CAP
                else 4096
                end
          keep << (buf = memory(cap)) << (out = memory(24))
          out[0, 24] = [buf.to_i, cap, 0].pack('J3')
          outs << [code, out, buf]
          out
        when 'P64', 'P32', 'PZ'
          keep << (ptr = memory(8))
          outs << [code, ptr, nil]
          ptr
        else scalar(name, rest.shift, BITS.fetch(code))
        end
      end
      [fn.call(*argv), outs, keep]
    end

    def string(name, value, keep)
      return Fiddle::NULL if value.nil?
      raise TypeError, "nextssl_#{name}: String or nil expected, got #{value.class}" unless value.is_a?(String) || value.is_a?(Symbol)

      text = value.to_s.b
      raise ArgumentError, "nextssl_#{name}: a string argument contains a NUL byte" if text.include?("\0")

      keep << (ptr = memory(text.bytesize + 1))
      ptr[0, text.bytesize] = text unless text.empty?
      ptr
    end

    def input(name, value, keep)
      raise TypeError, "nextssl_#{name}: String expected for a byte input, got #{value.class}" unless value.nil? || value.is_a?(String)

      bytes = value.to_s.b
      address = 0
      unless bytes.empty?
        keep << (buf = memory(bytes.bytesize))
        buf[0, bytes.bytesize] = bytes
        address = buf.to_i
      end
      keep << (ptr = memory(16))
      ptr[0, 16] = [address, bytes.bytesize].pack('J2')
      ptr
    end

    def scalar(name, value, bits)
      raise TypeError, "nextssl_#{name}: Integer expected, got #{value.class}" unless value.is_a?(Integer)
      raise RangeError, "nextssl_#{name}: #{value} does not fit in #{bits} bits" unless value >= 0 && value < (1 << bits)

      value
    end

    def result(kind, ptr, buf)
      case kind
      when 'O'
        len = ptr[0, 24].unpack('J3')[2]
        len.zero? ? ''.b : buf[0, len]
      when 'P32' then ptr[0, 4].unpack1('L')
      else ptr[0, 8].unpack1('Q')
      end
    end
  end
end
