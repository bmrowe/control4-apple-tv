-- The crypto provider: native lua-openssl where it works, primitives.lua where it does not.

local shared = require("apple_tv.shared")
local has_c4, clock_ms, Log, Bytes = shared.has_c4, shared.clock_ms, shared.Log, shared.Bytes
local TLV8 = require("apple_tv.codecs").TLV8
local primitives = require("apple_tv.primitives")
local Bit32, ChaCha20Poly1305Pure = primitives.Bit32, primitives.ChaCha20Poly1305Pure
local SRP, X25519Pure = primitives.SRP, primitives.X25519Pure
local _bn, _P, _L, fadd = primitives._bn, primitives._P, primitives._L, primitives.fadd
local fsub, fmul, fsqr, finv = primitives.fsub, primitives.fmul, primitives.fsqr, primitives.finv
local le_to_bn, bn_to_le = primitives.le_to_bn, primitives.bn_to_le
local _ensure_curve, Ed25519Pure = primitives._ensure_curve, primitives.Ed25519Pure
local _sha512_bytes, _clamp = primitives._sha512_bytes, primitives._clamp

local Crypto = {
  provider = nil,
}

function Crypto.set_provider(provider)
  Crypto.provider = provider
end

local function crypto_method(crypto, name)
  local provider = crypto
  if provider == nil or provider == Crypto then
    provider = Crypto.provider
  end
  if provider and type(provider[name]) == "function" then
    return provider[name]
  end

  error("crypto provider does not implement " .. name)
end

local function optional_crypto_method(crypto, name)
  local provider = crypto
  if provider == nil or provider == Crypto then
    provider = Crypto.provider
  end
  if provider and type(provider[name]) == "function" then
    return provider[name]
  end
  return nil
end

function Crypto.hmac_sha512(key, data)
  if Crypto.provider and type(Crypto.provider.hmac_sha512) == "function" then
    return Crypto.provider.hmac_sha512(key, data)
  end

  if has_c4() and C4.HMAC then
    local result, err = C4:HMAC("SHA512", key, data, {
      return_encoding = "NONE",
      key_encoding = "NONE",
      data_encoding = "NONE",
    })
    assert(not err, err)
    return result
  end

  error("hmac_sha512 requires Control4 C4:HMAC or an injected crypto provider")
end

function Crypto.sha512(data)
  return _sha512_bytes(data)
end

function Crypto.hkdf_sha512(salt, info, ikm)
  if Crypto.provider and type(Crypto.provider.hkdf_sha512) == "function" then
    return Crypto.provider.hkdf_sha512(salt, info, ikm)
  end

  local prk = Crypto.hmac_sha512(salt or "", ikm)
  return Crypto.hmac_sha512(prk, info .. string.char(0x01)):sub(1, 32)
end

function Crypto.generate_x25519_keypair()
  return crypto_method(Crypto, "generate_x25519_keypair")()
end

Crypto.IDENTITY_MISMATCH = "not the Apple TV this driver paired with"

function Crypto.pair_verify_response(credentials, private_key, public_key, server_public_key, encrypted_data)
  return crypto_method(Crypto, "pair_verify_response")(
    credentials, private_key, public_key, server_public_key, encrypted_data)
end

function Crypto.encrypt(output_key, plaintext, aad, nonce)
  return crypto_method(Crypto, "encrypt")(output_key, plaintext, aad, nonce)
end

function Crypto.decrypt(input_key, ciphertext, aad, nonce)
  return crypto_method(Crypto, "decrypt")(input_key, ciphertext, aad, nonce)
end

function Crypto.random_bytes(n)
  return crypto_method(Crypto, "random_bytes")(n)
end

function Crypto.generate_ed25519_keypair()
  return crypto_method(Crypto, "generate_ed25519_keypair")()
end

function Crypto.ed25519_sign(private_key_bytes, message)
  return crypto_method(Crypto, "ed25519_sign")(private_key_bytes, message)
end

local OpenSSLCrypto = {
  openssl = nil,
  out_counter = 0,
  in_counter = 0,
  self_tested = false,
  ed25519_private_key_cache = {},
}

function OpenSSLCrypto.load_openssl()
  if OpenSSLCrypto.openssl then
    return OpenSSLCrypto.openssl
  end

  local ok, openssl_or_err = pcall(require, "openssl")
  assert(ok, "Control4 lua-openssl is required for live Companion crypto: " .. tostring(openssl_or_err))
  OpenSSLCrypto.openssl = openssl_or_err
  return OpenSSLCrypto.openssl
end

function OpenSSLCrypto._nonce12(value)
  return Bytes.uint_le(value, 12)
end

function OpenSSLCrypto._hap_nonce(label)
  assert(type(label) == "string" and #label <= 12, "HAP nonce label is too long")
  return string.rep("\0", 12 - #label) .. label
end

local function openssl_assert(value, err, label)
  if value == nil or value == false then
    error(label .. " failed: " .. tostring(err))
  end
  return value
end

-- lua-openssl 0.8.5 refuses X25519 derive, but curve25519 maps onto curves it
-- does handle. Keygen: an RFC 8410 X25519 key imports and exports its public
-- key, as Ed25519's does. Shared secret: ECDH on Wei25519 (x = u + A/3)
-- from explicit-parameter DER keys. Each half is adopted only if it passes its
-- known answers; twist and low-order peers fall back to the ladder.
local function _resolve_native_x25519()
  local ok, openssl = pcall(require, "openssl")
  if not ok or type(openssl) ~= "table" or type(openssl.pkey) ~= "table" then return false end
  local read, derive = openssl.pkey.read, openssl.pkey.derive
  if type(read) ~= "function" then return false end
  local _bn, _P, _L = _ensure_curve()
  local function u_of(u_bytes)
    local b = { u_bytes:byte(1, 32) }
    b[32] = b[32] % 128
    for i = 1, 32 do b[i] = string.char(b[i]) end
    return _bn.mod(le_to_bn(table.concat(b)), _P)
  end
  local native = {}

  local pkcs8_x = Bytes.from_hex("302e020100300506032b656e04220420")
  local function keygen_from_scalar(k)
    return { private_key = k, public_key = read(pkcs8_x .. k, true, "der"):get_public():export("der"):sub(-32) }
  end
  local alice = Bytes.from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
  local ran, pair = pcall(keygen_from_scalar, alice)
  if ran and type(pair) == "table"
      and pair.public_key == Bytes.from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a") then
    function native.keygen() return keygen_from_scalar(OpenSSLCrypto.random_bytes(32)) end
  end

  if type(derive) == "function" then
    local function der(tag, body)
      local n, len = #body, ""
      if n < 128 then
        len = string.char(n)
      else
        while n > 0 do len = string.char(n % 256) .. len; n = math.floor(n / 256) end
        len = string.char(128 + #len) .. len
      end
      return string.char(tag) .. len .. body
    end
    local function be32(v) return bn_to_le(v, 32):reverse() end
    local function int(bytes)
      bytes = bytes:gsub("^%z+", "")
      if bytes == "" or bytes:byte(1) >= 128 then bytes = "\0" .. bytes end
      return der(0x02, bytes)
    end
    local function seq(...) return der(0x30, table.concat({ ... })) end
    local A = _bn.number(486662)
    local a3 = fmul(A, finv(_bn.number(3)))
    local wa = fmul(fsub(_bn.number(3), fsqr(A)), finv(_bn.number(3)))
    local wb = fmul(fsub(fmul(_bn.number(2), fmul(A, fsqr(A))), fmul(_bn.number(9), A)), finv(_bn.number(27)))
    local gx = fadd(_bn.number(9), a3)
    local gy = _bn.sqrtmod(fadd(fmul(gx, fadd(fsqr(gx), wa)), wb), _P)
    local G = "\4" .. be32(gx) .. be32(gy)
    local params = seq(int("\1"), seq(Bytes.from_hex("06072a8648ce3d0101"), int(be32(_P))),
      seq(der(0x04, be32(wa)), der(0x04, be32(wb))), der(0x04, G), int(be32(_L)), int("\8"))
    local spki = seq(Bytes.from_hex("06072a8648ce3d0201"), params)
    local function shared(k, u_bytes)
      -- a compressed point off the curve (u on the twist) fails to import
      local peer = read(seq(spki, der(0x03, "\0\2" .. be32(fadd(u_of(u_bytes), a3)))), false, "der")
      if not peer then return nil end
      -- the unchecked G stands in for k*G, which d2i would otherwise compute
      local key = read(seq(int("\1"), der(0x04, _clamp(k):reverse()), der(0xa0, params),
        der(0xa1, der(0x03, "\0" .. G))), true, "der")
      return bn_to_le(fsub(_bn.text(derive(key, peer)), a3), 32)
    end
    local bob = Bytes.from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    local twist = string.char(2) .. string.rep("\0", 31)
    local ran_dh, rfc, off_curve = pcall(function()
      local twist_ok, twist_out = pcall(shared, alice, twist)
      return shared(alice, bob), twist_ok and twist_out or nil
    end)
    if ran_dh and off_curve == nil and rfc ==
        Bytes.from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742") then
      native.shared = shared
    end
  end
  return (native.keygen or native.shared) and native or false
end

function OpenSSLCrypto.x25519_backend()
  if OpenSSLCrypto._x25519_native == nil then
    local ok, native = pcall(_resolve_native_x25519)
    OpenSSLCrypto._x25519_native = ok and native or false
  end
  local native = OpenSSLCrypto._x25519_native or {}
  return (native.keygen and "native" or "lua") .. "+" .. (native.shared and "native" or "lua")
end

function OpenSSLCrypto.generate_x25519_keypair()
  OpenSSLCrypto.x25519_backend()
  local native = OpenSSLCrypto._x25519_native
  if native and native.keygen then
    local ok, pair = pcall(native.keygen)
    if ok and type(pair) == "table" and #pair.private_key == 32 and #pair.public_key == 32 then return pair end
  end
  local scalar = OpenSSLCrypto.random_bytes(32)
  return {
    private_key = scalar,
    public_key  = X25519Pure.mul(scalar, X25519Pure.BASE_POINT),
  }
end

function OpenSSLCrypto._derive_x25519(private_key, server_public_key)
  assert(type(private_key) == "string" and #private_key == 32,
    "X25519 private key must be 32 raw bytes")
  OpenSSLCrypto.x25519_backend()
  local native = OpenSSLCrypto._x25519_native
  if native and native.shared and type(server_public_key) == "string" and #server_public_key == 32 then
    local ok, secret = pcall(native.shared, private_key, server_public_key)
    if ok and type(secret) == "string" and #secret == 32 then return secret end
  end
  return X25519Pure.mul(private_key, server_public_key)
end

-- lua-openssl 0.8.5 refuses pkey.new("ed25519") but imports RFC 8410 DER keys
-- and signs via EVP_DigestSign with no digest. Adopted only if it reproduces
-- RFC 8032 test 1 and rejects a tampered signature and message.
local function _resolve_native_ed25519()
  local ok, openssl = pcall(require, "openssl")
  if not ok or type(openssl) ~= "table" then return false end
  local pkey, digest = openssl.pkey, openssl.digest
  if type(pkey) ~= "table" or type(digest) ~= "table" then return false end
  local read, sign_init, verify_init = pkey.read, digest.signInit, digest.verifyInit
  if type(read) ~= "function" or type(sign_init) ~= "function" or type(verify_init) ~= "function" then
    return false
  end
  local pkcs8 = Bytes.from_hex("302e020100300506032b657004220420")
  local spki = Bytes.from_hex("302a300506032b6570032100")
  local native = { private_keys = setmetatable({}, { __mode = "k" }) }
  function native.sign(expanded, message)
    local key = native.private_keys[expanded]
    if not key then
      key = assert(read(pkcs8 .. expanded.private_key, true, "der"))
      native.private_keys[expanded] = key
    end
    local signature = sign_init(nil, key):sign(message)
    assert(type(signature) == "string" and #signature == 64, "native Ed25519 signature invalid")
    return signature
  end
  function native.public_key(seed)
    local public_key = read(pkcs8 .. seed, true, "der"):get_public():export("der"):sub(-32)
    assert(#public_key == 32, "native Ed25519 public key invalid")
    return public_key
  end
  function native.verify(public_key, signature, message)
    if native.peer ~= public_key then
      native.peer_key = assert(read(spki .. public_key, false, "der"))
      native.peer = public_key
    end
    return verify_init(nil, native.peer_key):verify(signature, message) == true
  end
  local seed = Bytes.from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
  local public_key = Bytes.from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
  local signature = Bytes.from_hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" ..
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
  local tampered = signature:sub(1, 63) .. string.char((signature:byte(64) + 1) % 256)
  local ran, passed = pcall(function()
    return native.sign({ private_key = seed }, "") == signature
      and native.public_key(seed) == public_key
      and native.verify(public_key, signature, "")
      and not native.verify(public_key, tampered, "")
      and not native.verify(public_key, signature, "x")
  end)
  if ran and passed == true then return native end
  return false
end

function OpenSSLCrypto.ed25519_backend()
  if OpenSSLCrypto._ed25519_native == nil then
    OpenSSLCrypto._ed25519_native = _resolve_native_ed25519()
  end
  return OpenSSLCrypto._ed25519_native and "native" or "lua"
end

function OpenSSLCrypto._sign_ed25519(private_key_bytes, data, public_key)
  local expanded = OpenSSLCrypto._expanded_ed25519_private_key(private_key_bytes)
  -- Ed25519 binds A into k = H(R || A || M), so a public key disagreeing with
  -- the scalar can only produce signatures that fail: corrupt credentials, not
  -- an alternate key.
  assert(not public_key or public_key == expanded.public_key,
    "Ed25519 public key does not match private key")
  if OpenSSLCrypto.ed25519_backend() == "native" then
    local ok, signature = pcall(OpenSSLCrypto._ed25519_native.sign, expanded, data)
    if ok then return signature end
  end
  return Ed25519Pure.sign_expanded(expanded, data)
end

function OpenSSLCrypto._expanded_ed25519_private_key(private_key_bytes)
  assert(type(private_key_bytes) == "string" and #private_key_bytes == 32, "Ed25519 private key must be 32 bytes")
  local key = Bytes.hex(private_key_bytes)
  local expanded = OpenSSLCrypto.ed25519_private_key_cache[key]
  if not expanded then
    local public_key
    if OpenSSLCrypto.ed25519_backend() == "native" then
      local ok, native_public = pcall(OpenSSLCrypto._ed25519_native.public_key, private_key_bytes)
      if ok then public_key = native_public end
    end
    expanded = Ed25519Pure.expand_private_key(private_key_bytes, public_key)
    OpenSSLCrypto.ed25519_private_key_cache[key] = expanded
  end
  return expanded
end

function OpenSSLCrypto._default_verify_ed25519(public_key_bytes, signature, data)
  if OpenSSLCrypto.ed25519_backend() == "native" then
    local ok, valid = pcall(OpenSSLCrypto._ed25519_native.verify, public_key_bytes, signature, data)
    if ok then return valid end
  end
  return Ed25519Pure.verify(public_key_bytes, signature, data)
end

OpenSSLCrypto._verify_ed25519 = OpenSSLCrypto._default_verify_ed25519

local function _timed_aead(label, fn, key, nonce, data, aad)
  if not Log.is_debug() then return fn(key, nonce, data, aad or "") end
  local started = clock_ms()
  local out = fn(key, nonce, data, aad or "")
  Log.debug("AEAD " .. label .. ": bytes=" .. #data .. " ms=" .. (clock_ms() - started))
  return out
end

function OpenSSLCrypto._chacha20_poly1305_encrypt(key, nonce, plaintext, aad)
  assert(#key == 32, "ChaCha20-Poly1305 key must be 32 bytes")
  assert(#nonce == 12, "ChaCha20-Poly1305 nonce must be 12 bytes")
  return _timed_aead("encrypt", ChaCha20Poly1305Pure.encrypt, key, nonce, plaintext, aad)
end

function OpenSSLCrypto._chacha20_poly1305_decrypt(key, nonce, ciphertext_and_tag, aad)
  assert(#key == 32, "ChaCha20-Poly1305 key must be 32 bytes")
  assert(#nonce == 12, "ChaCha20-Poly1305 nonce must be 12 bytes")
  return _timed_aead("decrypt", ChaCha20Poly1305Pure.decrypt, key, nonce, ciphertext_and_tag, aad)
end

function OpenSSLCrypto.encrypt(output_key, plaintext, aad, nonce)
  if not nonce then
    nonce = OpenSSLCrypto._nonce12(OpenSSLCrypto.out_counter)
    OpenSSLCrypto.out_counter = OpenSSLCrypto.out_counter + 1
  end
  return OpenSSLCrypto._chacha20_poly1305_encrypt(output_key, nonce, plaintext, aad)
end

function OpenSSLCrypto.decrypt(input_key, ciphertext, aad, nonce)
  if not nonce then
    nonce = OpenSSLCrypto._nonce12(OpenSSLCrypto.in_counter)
    OpenSSLCrypto.in_counter = OpenSSLCrypto.in_counter + 1
  end
  return OpenSSLCrypto._chacha20_poly1305_decrypt(input_key, nonce, ciphertext, aad)
end

-- One-shot openssl.hmac.hmac, adopted only if it reproduces RFC 4231 test 2
-- and an empty-key answer (HKDF salts can be empty).
local function _resolve_native_hmac()
  local ok, openssl = pcall(require, "openssl")
  local hmac = ok and type(openssl) == "table" and type(openssl.hmac) == "table" and openssl.hmac.hmac
  if type(hmac) ~= "function" then return false end
  local function native(key, data)
    return hmac("sha512", data, key, true)
  end
  local ran, passed = pcall(function()
    return native("Jefe", "what do ya want for nothing?") == Bytes.from_hex(
      "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554" ..
      "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")
      and native("", "data") == Bytes.from_hex(
      "768c8b8791fd5a59d1cd1edb860054d746b181926b0551bcff4bd4e135f4bbc8" ..
      "9e395f9f250f8b582ebe92d3ff63dd401d3ab2af85790b24ecd92dce7466c16d")
  end)
  if ran and passed == true then return native end
  return false
end

function OpenSSLCrypto.hmac_backend()
  if OpenSSLCrypto._hmac_native == nil then
    OpenSSLCrypto._hmac_native = _resolve_native_hmac()
  end
  return OpenSSLCrypto._hmac_native and "native" or "lua"
end

function OpenSSLCrypto.hmac_sha512(key, data)
  assert(type(key) == "string" and type(data) == "string", "HMAC-SHA512 requires string inputs")
  if OpenSSLCrypto.hmac_backend() == "native" then
    local ok, mac = pcall(OpenSSLCrypto._hmac_native, key, data)
    if ok and type(mac) == "string" and #mac == 64 then return mac end
  end
  local block_size = 128
  if #key > block_size then
    key = _sha512_bytes(key)
  end
  if #key < block_size then
    key = key .. string.rep("\0", block_size - #key)
  end
  local ipad, opad = {}, {}
  for i = 1, block_size do
    local b = key:byte(i)
    ipad[i] = string.char(Bit32.bxor(b, 0x36))
    opad[i] = string.char(Bit32.bxor(b, 0x5c))
  end
  return _sha512_bytes(table.concat(opad) .. _sha512_bytes(table.concat(ipad) .. data))
end

function OpenSSLCrypto.hkdf_sha512(salt, info, ikm)
  local prk = OpenSSLCrypto.hmac_sha512(salt or "", ikm)
  return OpenSSLCrypto.hmac_sha512(prk, info .. string.char(0x01)):sub(1, 32)
end

function OpenSSLCrypto.random_bytes(n)
  assert(type(n) == "number" and n >= 0, "random byte count must be non-negative")
  local openssl = OpenSSLCrypto.load_openssl()
  local rand = openssl.rand
  if rand and type(rand.bytes) == "function" then
    local bytes, err = rand.bytes(n)
    bytes = openssl_assert(bytes, err, "openssl.rand.bytes")
    assert(#bytes == n, "openssl.rand.bytes returned wrong length")
    return bytes
  end

  -- One unbuffered handle for the driver's lifetime; reopened once if it fails.
  for _ = 1, 2 do
    if not OpenSSLCrypto._urandom then
      local file, err = io.open("/dev/urandom", "rb")
      assert(file, "secure random source unavailable: openssl.rand.bytes and /dev/urandom failed: " .. tostring(err))
      file:setvbuf("no")
      OpenSSLCrypto._urandom = file
    end
    local file = OpenSSLCrypto._urandom
    local ok, bytes = pcall(file.read, file, n)
    if ok and type(bytes) == "string" and #bytes == n then return bytes end
    pcall(file.close, file)
    OpenSSLCrypto._urandom = nil
  end
  error("secure random source returned wrong length")
end

function OpenSSLCrypto.generate_ed25519_keypair()
  local private_key = OpenSSLCrypto.random_bytes(32)
  return {
    private_key = private_key,
    public_key = OpenSSLCrypto._expanded_ed25519_private_key(private_key).public_key,
  }
end

function OpenSSLCrypto.ed25519_sign(private_key_bytes, message)
  assert(type(private_key_bytes) == "string" and #private_key_bytes == 32)
  return OpenSSLCrypto._sign_ed25519(private_key_bytes, message)
end

function OpenSSLCrypto.pair_verify_response(credentials, private_key, public_key, server_public_key, encrypted_data)
  local shared_secret = OpenSSLCrypto._derive_x25519(private_key, server_public_key)
  local session_key = OpenSSLCrypto.hkdf_sha512("Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info", shared_secret)
  local nonce = OpenSSLCrypto._hap_nonce("PV-Msg02")
  local decrypted = OpenSSLCrypto._chacha20_poly1305_decrypt(
    session_key,
    nonce,
    encrypted_data
  )
  local ok, decrypted_tlv_or_err = pcall(TLV8.decode, decrypted)
  if not ok then
    Log.error("Pair-Verify decrypted TLV decode failed: len=" .. tostring(#(decrypted or "")) ..
      " head=" .. Bytes.hex((decrypted or ""):sub(1, 32)) ..
      " tail=" .. Bytes.hex((decrypted or ""):sub(math.max(1, #(decrypted or "") - 31))) ..
      " encrypted_head=" .. Bytes.hex(encrypted_data:sub(1, 32)))
    error(decrypted_tlv_or_err, 2)
  end
  local decrypted_tlv = decrypted_tlv_or_err

  local identifier = decrypted_tlv[1]
  local signature = decrypted_tlv[10]
  assert(identifier == credentials.atv_id, Crypto.IDENTITY_MISMATCH)
  assert(signature, "Apple TV Pair-Verify signature missing")

  local device_info = server_public_key .. identifier .. public_key
  local verify_ok = OpenSSLCrypto._verify_ed25519(credentials.ltpk, signature, device_info)
  assert(verify_ok, Crypto.IDENTITY_MISMATCH)

  local controller_info = public_key .. credentials.client_id .. server_public_key
  if not credentials.controller_ltpk then
    local public_ok, expanded = pcall(OpenSSLCrypto._expanded_ed25519_private_key, credentials.ltsk)
    if public_ok then
      credentials.controller_ltpk = expanded.public_key
    end
  end
  local controller_signature = OpenSSLCrypto._sign_ed25519(
    credentials.ltsk, controller_info, credentials.controller_ltpk)
  local response_tlv = TLV8.encode_ordered({
    { 1, credentials.client_id },
    { 10, controller_signature },
  })

  local encrypted_response = OpenSSLCrypto._chacha20_poly1305_encrypt(
    session_key, OpenSSLCrypto._hap_nonce("PV-Msg03"), response_tlv)
  return encrypted_response, shared_secret
end

function OpenSSLCrypto.install()
  Crypto.set_provider(OpenSSLCrypto)
end

function OpenSSLCrypto.self_test(progress)
  progress = progress or function() end
  -- Vectors go through the production entry points, so this checks whichever
  -- backend (native or Lua) each primitive resolved to.
  progress("crypto self-test: X25519 RFC 7748 started")
  local x_alice_priv = Bytes.from_hex(
    "77076d0a7318a57d3c16c17251b26645" ..
    "df4c2f87ebc0992ab177fba51db92c2a"
  )
  local x_bob_pub = Bytes.from_hex(
    "de9edb7d7b7dc1b4d35b61c2ece43537" ..
    "3f8343c85b78674dadfc7e146f882b4f"
  )
  local x_alice_pub = Bytes.from_hex(
    "8520f0098930a754748b7ddcb43ef75a" ..
    "0dbf3a0d26381af4eba4a98eaa9b4e6a"
  )
  local x_expected = Bytes.from_hex(
    "4a5d9d5ba4ce2de1728e3bf480350f25" ..
    "e07e21c947d19e3376f09b3c1e161742"
  )
  local x_public = OpenSSLCrypto._derive_x25519(x_alice_priv, X25519Pure.BASE_POINT)
  if x_public ~= x_alice_pub then
    error("X25519 RFC 7748 base point vector failed: got " ..
      Bytes.hex(x_public) .. " expected " .. Bytes.hex(x_alice_pub))
  end
  local x_shared = OpenSSLCrypto._derive_x25519(x_alice_priv, x_bob_pub)
  if x_shared ~= x_expected then
    error("X25519 RFC 7748 test vector failed: got " ..
      Bytes.hex(x_shared) .. " expected " .. Bytes.hex(x_expected))
  end
  local x_pair = OpenSSLCrypto.generate_x25519_keypair()
  assert(OpenSSLCrypto._derive_x25519(x_pair.private_key, X25519Pure.BASE_POINT) == x_pair.public_key,
    "X25519 generated keypair is inconsistent")
  progress("crypto self-test: X25519 RFC 7748 passed")

  progress("crypto self-test: HMAC-SHA512 started")
  local hmac = OpenSSLCrypto.hmac_sha512("key", "data")
  local expected_hmac = Bytes.from_hex(
    "3c5953a18f7303ec653ba170ae334fafa08e3846f2efe317b87efce82376253c" ..
    "b52a8c31ddcde5a3a2eee183c2b34cb91f85e64ddbc325f7692b199473579c58"
  )
  assert(hmac == expected_hmac, "HMAC-SHA512 vector failed")
  progress("crypto self-test: HMAC-SHA512 passed")

  progress("crypto self-test: HKDF-SHA512 started")
  local hkdf = OpenSSLCrypto.hkdf_sha512(
    "Pair-Verify-Encrypt-Salt",
    "Pair-Verify-Encrypt-Info",
    Bytes.from_hex("000102030405060708090a0b0c0d0e0f" ..
      "101112131415161718191a1b1c1d1e1f")
  )
  local expected_hkdf = Bytes.from_hex(
    "faf9f3558a8ed1e45219bd94fb6d27e5b43a1bc861157fc2a0d291d8e3df410a"
  )
  assert(hkdf == expected_hkdf, "HKDF-SHA512 vector failed")
  progress("crypto self-test: HKDF-SHA512 passed")

  -- Exercise the actual SRP production path (SRP.compute_A -> bn.powmod on the
  -- 3072-bit modulus), not a self-test-only helper. With generator g=5 and
  -- exponent a=3, A = g^a mod N = 125 (the modulus is far larger than 125).
  progress("crypto self-test: native SRP compute_A started")
  local srp_A = SRP.compute_A(string.rep("\0", 31) .. string.char(3))
  assert(srp_A == string.rep("\0", 383) .. string.char(125), "native SRP compute_A failed")
  progress("crypto self-test: native SRP compute_A passed")

  progress("crypto self-test: ChaCha20-Poly1305 started")
  local key = Bytes.from_hex(
    "000102030405060708090a0b0c0d0e0f" ..
    "101112131415161718191a1b1c1d1e1f"
  )
  local nonce = Bytes.from_hex("000102030405060708090a0b")
  local plaintext = "plaintext"
  local aad = "aad"
  local expected_ciphertext = Bytes.from_hex("f99769694763c038c388540d8367db9102148f2c2034e779d0")
  local ciphertext = OpenSSLCrypto._chacha20_poly1305_encrypt(key, nonce, plaintext, aad)
  if ciphertext ~= expected_ciphertext then
    error("ChaCha20-Poly1305 encrypt vector failed: got " ..
      Bytes.hex(ciphertext) .. " expected " .. Bytes.hex(expected_ciphertext))
  end
  plaintext = OpenSSLCrypto._chacha20_poly1305_decrypt(key, nonce, ciphertext, aad)
  assert(plaintext == "plaintext", "ChaCha20-Poly1305 roundtrip failed")
  local bad_tag = ciphertext:sub(1, #ciphertext - 1) ..
    string.char((ciphertext:byte(#ciphertext) + 1) % 256)
  local bad_ok = pcall(OpenSSLCrypto._chacha20_poly1305_decrypt, key, nonce, bad_tag, aad)
  assert(not bad_ok, "ChaCha20-Poly1305 bad tag was accepted")
  progress("crypto self-test: ChaCha20-Poly1305 passed")

  progress("crypto self-test: secure random started")
  local random_sample = OpenSSLCrypto.random_bytes(32)
  assert(type(random_sample) == "string" and #random_sample == 32, "secure random failed")
  progress("crypto self-test: secure random passed")

  progress("crypto self-test: Ed25519 started")
  local ed_seed = Bytes.from_hex("9d61b19deffd5a60ba844af492ec2cc4" .. "4449c5697b326919703bac031cae7f60")
  local ed_public = OpenSSLCrypto._expanded_ed25519_private_key(ed_seed).public_key
  local ed_expected_public = Bytes.from_hex("d75a980182b10ab7d54bfed3c964073a" .. "0ee172f3daa62325af021a68f707511a")
  assert(ed_public == ed_expected_public, "Ed25519 RFC 8032 public key vector failed")
  local ed_signature = OpenSSLCrypto._sign_ed25519(ed_seed, "", ed_public)
  local ed_expected_signature = Bytes.from_hex(
    "e5564300c360ac729086e2cc806e828a" ..
    "84877f1eb8e5d974d873e06522490155" ..
    "5fb8821590a33bacc61e39701cf9b46b" ..
    "d25bf5f0595bbe24655141438e7a100b"
  )
  assert(ed_signature == ed_expected_signature, "Ed25519 RFC 8032 signature vector failed")
  assert(OpenSSLCrypto._verify_ed25519(ed_public, ed_signature, "") == true, "Ed25519 RFC 8032 verify vector failed")
  assert(not OpenSSLCrypto._verify_ed25519(ed_public, ed_signature, "x"), "Ed25519 accepted a tampered message")
  progress("crypto self-test: Ed25519 passed")

  OpenSSLCrypto.self_tested = true
  return true
end

return {
  Crypto = Crypto,
  crypto_method = crypto_method,
  optional_crypto_method = optional_crypto_method,
  OpenSSLCrypto = OpenSSLCrypto,
}
