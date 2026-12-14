-- NextSSL (Next Superset Security Library) for Lua: an open, programmable archive of cryptographic algorithms,
-- post-quantum first. Needs the LuaJIT FFI, or the `cffi-lua` rock on other Lua versions, and the programs
-- curl and tar for the first-use download.
--
--   local nextssl = require "nextssl"
--   local digest = nextssl.hash("sha3-256", "abc")
--   local pk, sk = nextssl.call("kem_keygen", "ml-kem-768", nil)
--
-- Every C function nextssl_<name> is call("<name>", ...): string or nil for const char*, binary string for
-- inputs, number for scalars; the outputs are the return values. An error code raises a table {code=, message=}.
-- Early development: not audited, not for production.
local ok, ffi = pcall(require, "ffi")
if not ok then
   ok, ffi = pcall(require, "cffi")
   if not ok then error("nextssl: needs LuaJIT, or the cffi-lua rock", 0) end
end
local abi = require "nextssl.abi"

local M = { version = abi.version }
local unpack = table.unpack or unpack
local ERR_BAD_OUTPUT_LEN = 10
-- A session step consumes its handle on the C side: 1 MiB up front, never retried.
local SESSION_OUT_CAP = 1048576
local NO_RETRY = {
   root_pake_start = true, root_pake_step = true,
   root_threshold_start = true, root_threshold_step = true,
}
local WORDS = { P64 = "uint64_t[1]", P32 = "uint32_t[1]", PZ = "size_t[1]" }
local LIMIT = { U64 = 2 ^ 53, Z = 2 ^ 53, U32 = 2 ^ 32, U16 = 2 ^ 16 }
local windows = ffi.os == "Windows"
local sep = windows and "\\" or "/"
local libraries, declared = {}, false

local function is_output(code) return code == "O" or WORDS[code] ~= nil end

function M.platform_name()
   local name = (({ Linux = "linux", OSX = "macos", Windows = "windows" })[ffi.os] or ffi.os) .. "-" .. ffi.arch
   local known = { ["linux-x64"] = 1, ["linux-arm64"] = 1, ["windows-x64"] = 1, ["windows-arm64"] = 1, ["macos-arm64"] = 1 }
   if not known[name] then error("nextssl " .. abi.version .. ": no prebuilt library for " .. name, 0) end
   return name
end

local function env(name)
   local v = os.getenv(name)
   if v ~= "" then return v end
end

function M.cache_dir()
   if env "NEXTSSL_CACHE" then return env "NEXTSSL_CACHE" end
   if windows then return (env "LOCALAPPDATA" or env "TEMP" or error("nextssl: set NEXTSSL_CACHE", 0)) .. "\\nextssl" end
   local home = env "HOME" or error("nextssl: set NEXTSSL_CACHE", 0)
   if ffi.os == "OSX" then return home .. "/Library/Caches/nextssl" end
   return (env "XDG_CACHE_HOME" or home .. "/.cache") .. "/nextssl"
end

-- One argument for the shell. Windows paths cannot hold a double quote; % would be expanded, so it is refused.
local function quote(s)
   if windows then
      if s:find('["%%\r\n]') then error("nextssl: unsupported character in the path " .. s, 0) end
      return '"' .. s .. '"'
   end
   return "'" .. s:gsub("'", "'\\''") .. "'"
end

-- cmd.exe strips the outer quotes of a command line that holds more than one quoted word.
local function shell(command) return windows and '"' .. command .. '"' or command end

local function capture(command)
   local p = assert(io.popen(shell(command), "r"))
   local text = p:read "*a"
   p:close()
   return text
end

local function run(command)
   local status = os.execute(shell(command))
   if status ~= 0 and status ~= true then error("nextssl: command failed: " .. command, 0) end
end

local function exists(path)
   local f = io.open(path, "rb")
   if f then f:close() end
   return f ~= nil
end

local function sha256(path)
   local text
   if windows then
      text = capture("certutil -hashfile " .. quote(path) .. " SHA256")
   elseif ffi.os == "OSX" then
      text = capture("shasum -a 256 " .. quote(path))
   else
      text = capture("sha256sum " .. quote(path))
   end
   for word in text:gmatch "%x+" do
      if #word == 64 then return word:lower() end
   end
   error("nextssl: cannot compute the SHA-256 of " .. path, 0)
end

local function fetch(key, lib, dest)
   local archive = "nextssl-" .. abi.version .. "-" .. key .. ".tar.gz"
   run(windows and "if not exist " .. quote(dest) .. " mkdir " .. quote(dest) or "mkdir -p " .. quote(dest))
   local curl = "curl -fsSL --proto =https --retry 3 -o "
   local sums, file = dest .. sep .. "SHA256SUMS", dest .. sep .. archive
   run(curl .. quote(sums) .. " " .. quote(abi.release_url .. "/SHA256SUMS"))
   local want
   for line in io.lines(sums) do
      local sum, name = line:match "^(%x+)%s+%*?(%S+)"
      if name == archive then want = sum end
   end
   if not want then error("nextssl: " .. archive .. " is not in the release's SHA256SUMS", 0) end
   run(curl .. quote(file) .. " " .. quote(abi.release_url .. "/" .. archive))
   local got = sha256(file)
   if got ~= want then
      os.remove(file)
      error("nextssl: " .. archive .. " has SHA-256 " .. got .. ", expected " .. want, 0)
   end
   -- Only the library is unpacked; its path in the archive comes from the list of files.
   local tar = windows and quote((env "SystemRoot" or "C:\\Windows") .. "\\System32\\tar.exe") or "tar"
   local member
   for line in capture(tar .. " -tzf " .. quote(file)):gmatch "[^\r\n]+" do
      if line:sub(-#lib - 1) == "/" .. lib then member = line end
   end
   if not member then error("nextssl: " .. archive .. " holds no " .. lib, 0) end
   local _, depth = member:gsub("/", "")
   run(tar .. " -xzf " .. quote(file) .. " -C " .. quote(dest) .. " --strip-components=" .. depth .. " " .. quote(member))
   os.remove(file)
   local f = assert(io.open(dest .. sep .. "VERIFIED", "w"))
   f:write(want, "\n")
   f:close()
end

-- Path of the native library, downloaded and verified on first use (NEXTSSL_LIBRARY overrides it).
function M.library_path(copyleft)
   if env "NEXTSSL_LIBRARY" then return env "NEXTSSL_LIBRARY" end
   local plat = M.platform_name()
   local key = copyleft and plat .. "-copyleft" or plat
   local lib = windows and "nextssl_ffi.dll" or ffi.os == "OSX" and "libnextssl_ffi.dylib" or "libnextssl_ffi.so"
   local dest = table.concat({ M.cache_dir(), abi.version, key }, sep)
   if not exists(dest .. sep .. "VERIFIED") then fetch(key, lib, dest) end
   return dest .. sep .. lib
end

local function library(copyleft)
   if not declared then
      ffi.cdef(abi.cdef)
      declared = true
   end
   local key = copyleft and "copyleft" or "main"
   if not libraries[key] then libraries[key] = ffi.load(M.library_path(copyleft)) end
   return libraries[key]
end

-- The C value of one input; buffers that hold data are added to `keep` (they are wiped after the call).
local function convert(name, code, v, keep)
   if code == "S" then
      if v ~= nil and type(v) ~= "string" then error("nextssl_" .. name .. ": string or nil expected", 0) end
      if v and v:find("\0", 1, true) then error("nextssl_" .. name .. ": a string argument contains a NUL byte", 0) end
      return v
   elseif code == "I" then
      if v ~= nil and type(v) ~= "string" then error("nextssl_" .. name .. ": string expected for a byte input", 0) end
      v = v or ""
      local input = ffi.new "nextssl_in[1]"
      if #v > 0 then
         local buf = ffi.new("uint8_t[?]", #v)
         ffi.copy(buf, v, #v)
         keep[#keep + 1] = { buf, #v }
         input[0].ptr = buf
      end
      input[0].len = #v
      return input
   end
   if type(v) == "number" then
      if v < 0 or v >= LIMIT[code] or v % 1 ~= 0 then error("nextssl_" .. name .. ": " .. v .. " is out of range", 0) end
   elseif type(v) == "string" or not tonumber(v) then
      -- A 64-bit out-value (a handle) is a uint64_t cdata and may be passed on as it is.
      error("nextssl_" .. name .. ": number expected", 0)
   end
   return v
end

local function attempt(name, lib, codes, args, caps)
   local argv, outs, keep, next_arg, buffers = {}, {}, {}, 0, 0
   for i, code in ipairs(codes) do
      if code == "O" then
         buffers = buffers + 1
         local cap = caps and caps[buffers] or (NO_RETRY[name] and SESSION_OUT_CAP) or 4096
         local buf, out = ffi.new("uint8_t[?]", cap), ffi.new "nextssl_out[1]"
         keep[#keep + 1] = { buf, cap }
         out[0].ptr, out[0].cap, out[0].len = buf, cap, 0
         outs[#outs + 1] = { code, out, buf }
         argv[i] = out
      elseif WORDS[code] then
         argv[i] = ffi.new(WORDS[code])
         outs[#outs + 1] = { code, argv[i] }
      else
         next_arg = next_arg + 1
         argv[i] = convert(name, code, args[next_arg], keep)
      end
   end
   local rc = tonumber(lib["nextssl_" .. name](unpack(argv, 1, #codes)))
   -- argv is used again here so that the arguments outlive the call.
   return rc, outs, keep, argv
end

local function invoke(copyleft, name, ...)
   local codes = abi.signatures[name]
   if not codes then error("nextssl: unknown function nextssl_" .. tostring(name), 3) end
   local args, given, inputs = { ... }, select("#", ...), 0
   for _, code in ipairs(codes) do
      if not is_output(code) then inputs = inputs + 1 end
   end
   if given ~= inputs then
      error(("nextssl_%s: %d argument(s) given, %d expected"):format(name, given, inputs), 3)
   end
   local lib = library(copyleft)
   local caps
   while true do
      local rc, outs, keep = attempt(name, lib, codes, args, caps)
      local res, new_caps = {}, {}
      for i, o in ipairs(outs) do
         if o[1] == "O" then
            new_caps[#new_caps + 1] = math.max(tonumber(o[2][0].len), tonumber(o[2][0].cap))
            if rc == 0 then res[i] = ffi.string(o[3], o[2][0].len) end
         elseif o[1] == "P64" then
            res[i] = o[2][0]
         else
            res[i] = tonumber(o[2][0])
         end
      end
      for _, m in ipairs(keep) do ffi.fill(m[1], m[2]) end
      if name == "abi_version" then return rc end
      if rc == 0 then return unpack(res, 1, #outs) end
      if rc ~= ERR_BAD_OUTPUT_LEN or caps or NO_RETRY[name] then
         local text = ffi.string(lib.nextssl_error_message(rc))
         error(setmetatable({ code = rc, message = text }, {
            __tostring = function(e) return "nextssl error " .. e.code .. ": " .. e.message end,
         }), 0)
      end
      caps = new_caps
   end
end

-- Calls nextssl_<name> of the main library.
function M.call(name, ...) return invoke(false, name, ...) end

-- Calls nextssl_<name> of the library that also holds the GPL/LGPL algorithms.
function M.call_copyleft(name, ...) return invoke(true, name, ...) end

-- Digest of data with a safe/standard hash algorithm (binary string).
function M.hash(alg, data, params) return (invoke(false, "hash_with", alg, params, data)) end

-- Every algorithm of the main library (or of one kind) as JSON text.
function M.algorithms_json(kind) return (invoke(false, "algorithms_json", kind)) end

return M
