-- Paste into the Apple TV driver's Lua tab in Composer. Blocks the driver ~1 s.
-- Checks whether lua-openssl gives an X25519 public key from a PKCS#8 DER import,
-- and times it against our Ed25519-mapped keygen and the bn ladder.
local function upvalue(fn, want)
  for i = 1, 255 do
    local name, value = debug.getupvalue(fn, i)
    if name == nil then return nil end
    if name == want then return value end
  end
end
local C4D = upvalue(EC.CONNECT_COMPANION, "C4Driver")
local O = upvalue(C4D.init, "OpenSSLCrypto")
local X = upvalue(O.generate_x25519_keypair, "X25519Pure")
local ossl = require("openssl")
local function now() return C4:GetTime() end
local function time(fn)
  fn()
  local n, t0 = 0, now()
  repeat fn(); n = n + 1 until now() - t0 >= 100
  return (now() - t0) / n, n
end
local function bench(label, fn)
  local ms, n = time(fn)
  print(string.format("%-40s %9.4f ms  (n=%d)", label, ms, n))
end
local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end)) end
local function unhex(h) return (h:gsub("..", function(b) return string.char(tonumber(b, 16)) end)) end

local _, ossl_version = pcall(ossl.version)
print("driver v" .. tostring(C4:GetDriverConfigInfo("version")) .. ", runtime: " .. tostring(_VERSION) ..
  ", lua-openssl " .. tostring(ossl_version) .. ", x25519 backend=" .. O.x25519_backend())

local pkcs8 = unhex("302e020100300506032b656e04220420")
local function der_public(k)
  return ossl.pkey.read(pkcs8 .. k, true, "der"):get_public():export("der"):sub(-32)
end

-- RFC 7748 section 6.1
local alice = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
local want = unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
local ok, got = pcall(der_public, alice)
local works = ok and got == want
print("DER import, RFC 7748 Alice: " .. (works and "pass" or
  (ok and ("MISMATCH " .. hex(tostring(got))) or ("ERROR " .. tostring(got)))))
if works then
  -- OpenSSL clamps on its own, so raw scalars (all-0xff first) must still match the ladder
  local agree = 0
  for i = 1, 8 do
    local k = (i == 1) and string.rep("\255", 32) or O.random_bytes(32)
    if der_public(k) == X.mul(k, X.BASE_POINT) then agree = agree + 1 end
  end
  print(agree .. "/8 keys match the ladder")
  bench("DER keygen (random + import + export)", function() der_public(O.random_bytes(32)) end)
end
local native = O._x25519_native
if native and native.keygen then
  bench("Ed25519-mapped keygen (current)", native.keygen)
else
  print("Ed25519-mapped keygen: unavailable")
end
bench("bn ladder keygen (fallback)", function() X.mul(O.random_bytes(32), X.BASE_POINT) end)
