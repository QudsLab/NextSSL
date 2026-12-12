-- Smoke test: luajit test.lua
package.path = "./?.lua;./?/init.lua;" .. package.path
local n = require "nextssl"
local function hex(s) return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end)) end
assert(hex(n.hash("sha3-256", "abc")) == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", "sha3")
local pk, sk = n.call("kem_keygen", "ml-kem-768", nil)
local ct, ss = n.call("kem_encaps", "ml-kem-768", nil, pk)
assert(n.call("kem_decaps", "ml-kem-768", nil, sk, ct) == ss and #ss == 32, "ml-kem")
local x = n.call("xof", "shake256", nil, "", 5000)
assert(#x == 5000 and hex(x:sub(1, 16)) == "46b9dd2b0ba88d13233b3feb743eeb24", "shake256")
local ok, e = pcall(n.hash, "no-such-algorithm", "")
assert(not ok and type(e) == "table" and e.code ~= 0, "no error")
assert(not pcall(n.hash, "sha3-256\0x", ""), "NUL accepted")
assert(not pcall(n.call, "hash_with", "sha3-256"), "missing argument accepted")
local _, count = n.algorithms_json(nil):gsub('"id"', "")
print(("lua ok: %s %d %d algorithms"):format(n.version, #pk, count))
