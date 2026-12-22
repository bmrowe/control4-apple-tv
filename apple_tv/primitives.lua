-- ChaCha20-Poly1305, X25519, Ed25519 and SRP arithmetic, for where lua-openssl has no route.

local shared = require("apple_tv.shared")
local has_c4, Log, Bytes = shared.has_c4, shared.Log, shared.Bytes

local Bit32 = {}
do
  -- Director always provides a bit module; there is deliberately no pure-Lua
  -- substitute. The one we used to fall back on ran ChaCha20 ~30-47x slower
  -- while logging nothing, and refusing to load is easier to diagnose.
  local ops = bit32 or bit
  assert(ops, "Apple TV driver requires a native bit library (bit32 or bit); " ..
    "Director normally provides one. ChaCha20 cannot run without it.")
  Bit32.band = ops.band
  Bit32.bor = ops.bor
  Bit32.bxor = ops.bxor
  Bit32.lshift = ops.lshift
  Bit32.rshift = ops.rshift
  Bit32.rol = ops.rol or ops.lrotate or function(v, n)
    return ops.bor(ops.lshift(v, n), ops.rshift(v, 32 - n))
  end
end

local ChaCha20Poly1305Pure = {}
local _U32 = 4294967296
local _bxor, _rol, _floor, _char = Bit32.bxor, Bit32.rol, math.floor, string.char

local function _le32(s, i)
  local b1, b2, b3, b4 = s:byte(i, i + 3)
  return b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
end

local function _le32_words(s, n)
  local w = {}
  for i = 0, n - 1 do w[i] = _le32(s, 4 * i + 1) end
  return w
end

-- One ChaCha20 block into ks[0..15] as unsigned words. State lives in locals,
-- not tables: ~4x faster interpreted.
local function _chacha_block(ks, k, ctr, nw)
  local M = _U32
  local s0, s1, s2, s3 = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
  local s4, s5, s6, s7, s8, s9, s10, s11 = k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]
  local s12, s13, s14, s15 = ctr, nw[0], nw[1], nw[2]
  local x0, x1, x2, x3, x4, x5, x6, x7 = s0, s1, s2, s3, s4, s5, s6, s7
  local x8, x9, x10, x11, x12, x13, x14, x15 = s8, s9, s10, s11, s12, s13, s14, s15
  for _ = 1, 10 do
    x0 = (x0 + x4) % M; x12 = _rol(_bxor(x12, x0), 16); x8 = (x8 + x12) % M; x4 = _rol(_bxor(x4, x8), 12)
    x0 = (x0 + x4) % M; x12 = _rol(_bxor(x12, x0), 8);  x8 = (x8 + x12) % M; x4 = _rol(_bxor(x4, x8), 7)
    x1 = (x1 + x5) % M; x13 = _rol(_bxor(x13, x1), 16); x9 = (x9 + x13) % M; x5 = _rol(_bxor(x5, x9), 12)
    x1 = (x1 + x5) % M; x13 = _rol(_bxor(x13, x1), 8);  x9 = (x9 + x13) % M; x5 = _rol(_bxor(x5, x9), 7)
    x2 = (x2 + x6) % M; x14 = _rol(_bxor(x14, x2), 16); x10 = (x10 + x14) % M; x6 = _rol(_bxor(x6, x10), 12)
    x2 = (x2 + x6) % M; x14 = _rol(_bxor(x14, x2), 8);  x10 = (x10 + x14) % M; x6 = _rol(_bxor(x6, x10), 7)
    x3 = (x3 + x7) % M; x15 = _rol(_bxor(x15, x3), 16); x11 = (x11 + x15) % M; x7 = _rol(_bxor(x7, x11), 12)
    x3 = (x3 + x7) % M; x15 = _rol(_bxor(x15, x3), 8);  x11 = (x11 + x15) % M; x7 = _rol(_bxor(x7, x11), 7)
    x0 = (x0 + x5) % M; x15 = _rol(_bxor(x15, x0), 16); x10 = (x10 + x15) % M; x5 = _rol(_bxor(x5, x10), 12)
    x0 = (x0 + x5) % M; x15 = _rol(_bxor(x15, x0), 8);  x10 = (x10 + x15) % M; x5 = _rol(_bxor(x5, x10), 7)
    x1 = (x1 + x6) % M; x12 = _rol(_bxor(x12, x1), 16); x11 = (x11 + x12) % M; x6 = _rol(_bxor(x6, x11), 12)
    x1 = (x1 + x6) % M; x12 = _rol(_bxor(x12, x1), 8);  x11 = (x11 + x12) % M; x6 = _rol(_bxor(x6, x11), 7)
    x2 = (x2 + x7) % M; x13 = _rol(_bxor(x13, x2), 16); x8 = (x8 + x13) % M; x7 = _rol(_bxor(x7, x8), 12)
    x2 = (x2 + x7) % M; x13 = _rol(_bxor(x13, x2), 8);  x8 = (x8 + x13) % M; x7 = _rol(_bxor(x7, x8), 7)
    x3 = (x3 + x4) % M; x14 = _rol(_bxor(x14, x3), 16); x9 = (x9 + x14) % M; x4 = _rol(_bxor(x4, x9), 12)
    x3 = (x3 + x4) % M; x14 = _rol(_bxor(x14, x3), 8);  x9 = (x9 + x14) % M; x4 = _rol(_bxor(x4, x9), 7)
  end
  ks[0], ks[1], ks[2], ks[3] = (x0 + s0) % M, (x1 + s1) % M, (x2 + s2) % M, (x3 + s3) % M
  ks[4], ks[5], ks[6], ks[7] = (x4 + s4) % M, (x5 + s5) % M, (x6 + s6) % M, (x7 + s7) % M
  ks[8], ks[9], ks[10], ks[11] = (x8 + s8) % M, (x9 + s9) % M, (x10 + s10) % M, (x11 + s11) % M
  ks[12], ks[13], ks[14], ks[15] = (x12 + s12) % M, (x13 + s13) % M, (x14 + s14) % M, (x15 + s15) % M
end

local function _u32_le_bytes(v)
  return _char(v % 256, _floor(v / 256) % 256, _floor(v / 65536) % 256, _floor(v / 16777216))
end

function ChaCha20Poly1305Pure.block(key, counter, nonce)
  assert(#key == 32 and #nonce == 12, "ChaCha20 key/nonce length invalid")
  local ks, out = {}, {}
  _chacha_block(ks, _le32_words(key, 8), counter % _U32, _le32_words(nonce, 3))
  for i = 0, 15 do out[i + 1] = _u32_le_bytes(ks[i]) end
  return table.concat(out)
end

function ChaCha20Poly1305Pure.chacha20_xor(key, nonce, initial_counter, data)
  assert(#key == 32 and #nonce == 12, "ChaCha20 key/nonce length invalid")
  local k, nw, ks, out = _le32_words(key, 8), _le32_words(nonce, 3), {}, {}
  local len, pos, o, counter = #data, 1, 0, initial_counter % _U32
  while pos <= len do
    _chacha_block(ks, k, counter, nw)
    for w = 0, 15 do
      if pos > len then break end
      local v = ks[w]
      if pos + 3 <= len then
        o = o + 1
        out[o] = _u32_le_bytes(_bxor(v, _le32(data, pos)) % _U32)
        pos = pos + 4
      else
        while pos <= len do
          o = o + 1
          out[o] = _char(_bxor(v % 256, data:byte(pos)))
          v = _floor(v / 256)
          pos = pos + 1
        end
      end
    end
    counter = (counter + 1) % _U32
  end
  return table.concat(out)
end

local function _pad16(s)
  local rem = #s % 16
  if rem == 0 then return "" end
  return string.rep("\0", 16 - rem)
end

-- Poly1305 over 6 x 22-bit limbs; 2^132 = 4 * 2^130 == 20 (mod p). Worst-case
-- column sum is 6 * 2^23 * 20 * 2^22 < 2^52, exact in doubles.
function ChaCha20Poly1305Pure.poly1305_mac(msg, one_time_key)
  assert(type(one_time_key) == "string" and #one_time_key == 32, "Poly1305 one-time key must be 32 bytes")
  local floor, B22, B20 = _floor, 4194304, 1048576
  local key = one_time_key
  local w0, w1, w2, w3 = _le32(key, 1) % 268435456, _le32(key, 5) % 268435456,
    _le32(key, 9) % 268435456, _le32(key, 13) % 268435456
  w1, w2, w3 = w1 - w1 % 4, w2 - w2 % 4, w3 - w3 % 4
  local r0 = w0 % B22
  local r1 = floor(w0 / B22) + (w1 % 4096) * 1024
  local r2 = floor(w1 / 4096) + (w2 % 4) * B20
  local r3 = floor(w2 / 4) % B22
  local r4 = floor(w2 / 16777216) + (w3 % 16384) * 256
  local r5 = floor(w3 / 16384)
  local t1, t2, t3, t4, t5 = r1 * 20, r2 * 20, r3 * 20, r4 * 20, r5 * 20
  local h0, h1, h2, h3, h4, h5 = 0, 0, 0, 0, 0, 0
  local len, pos = #msg, 1
  while pos <= len do
    local hibit = 262144
    if pos + 15 <= len then
      w0, w1, w2, w3 = _le32(msg, pos), _le32(msg, pos + 4), _le32(msg, pos + 8), _le32(msg, pos + 12)
    else
      local blk = msg:sub(pos) .. "\1" .. string.rep("\0", 15 - (len - pos + 1))
      w0, w1, w2, w3 = _le32(blk, 1), _le32(blk, 5), _le32(blk, 9), _le32(blk, 13)
      hibit = 0
    end
    h0 = h0 + w0 % B22
    h1 = h1 + floor(w0 / B22) + (w1 % 4096) * 1024
    h2 = h2 + floor(w1 / 4096) + (w2 % 4) * B20
    h3 = h3 + floor(w2 / 4) % B22
    h4 = h4 + floor(w2 / 16777216) + (w3 % 16384) * 256
    h5 = h5 + floor(w3 / 16384) + hibit
    local d0 = h0 * r0 + h1 * t5 + h2 * t4 + h3 * t3 + h4 * t2 + h5 * t1
    local d1 = h0 * r1 + h1 * r0 + h2 * t5 + h3 * t4 + h4 * t3 + h5 * t2
    local d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * t5 + h4 * t4 + h5 * t3
    local d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * t5 + h5 * t4
    local d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0 + h5 * t5
    local d5 = h0 * r5 + h1 * r4 + h2 * r3 + h3 * r2 + h4 * r1 + h5 * r0
    local c
    c = floor(d0 / B22); h0 = d0 - c * B22; d1 = d1 + c
    c = floor(d1 / B22); h1 = d1 - c * B22; d2 = d2 + c
    c = floor(d2 / B22); h2 = d2 - c * B22; d3 = d3 + c
    c = floor(d3 / B22); h3 = d3 - c * B22; d4 = d4 + c
    c = floor(d4 / B22); h4 = d4 - c * B22; d5 = d5 + c
    c = floor(d5 / B22); h5 = d5 - c * B22; h0 = h0 + c * 20
    c = floor(h0 / B22); h0 = h0 - c * B22; h1 = h1 + c
    pos = pos + 16
  end
  -- fold bits >= 130 back in, carry fully, then subtract p if h >= p
  local c = floor(h5 / B20); h5 = h5 - c * B20; h0 = h0 + c * 5
  c = floor(h0 / B22); h0 = h0 - c * B22; h1 = h1 + c
  c = floor(h1 / B22); h1 = h1 - c * B22; h2 = h2 + c
  c = floor(h2 / B22); h2 = h2 - c * B22; h3 = h3 + c
  c = floor(h3 / B22); h3 = h3 - c * B22; h4 = h4 + c
  c = floor(h4 / B22); h4 = h4 - c * B22; h5 = h5 + c
  c = floor(h5 / B20); h5 = h5 - c * B20; h0 = h0 + c * 5
  local g0 = h0 + 5
  c = floor(g0 / B22); g0 = g0 - c * B22
  local g1 = h1 + c; c = floor(g1 / B22); g1 = g1 - c * B22
  local g2 = h2 + c; c = floor(g2 / B22); g2 = g2 - c * B22
  local g3 = h3 + c; c = floor(g3 / B22); g3 = g3 - c * B22
  local g4 = h4 + c; c = floor(g4 / B22); g4 = g4 - c * B22
  local g5 = h5 + c
  if g5 >= B20 then
    h0, h1, h2, h3, h4, h5 = g0, g1, g2, g3, g4, g5 - B20
  end
  -- tag = (h + s) mod 2^128
  local o0 = h0 + (h1 % 1024) * B22 + _le32(key, 17)
  local o1 = floor(h1 / 1024) + (h2 % B20) * 4096 + _le32(key, 21) + floor(o0 / _U32)
  local o2 = floor(h2 / B20) + h3 * 4 + (h4 % 256) * 16777216 + _le32(key, 25) + floor(o1 / _U32)
  local o3 = floor(h4 / 256) + (h5 % 262144) * 16384 + _le32(key, 29) + floor(o2 / _U32)
  return _u32_le_bytes(o0 % _U32) .. _u32_le_bytes(o1 % _U32) ..
    _u32_le_bytes(o2 % _U32) .. _u32_le_bytes(o3 % _U32)
end

-- lua-openssl 0.8.5 can't feed AEAD AAD, but plain "chacha20" needs none
-- (IV = LE counter .. nonce). Adopted only if it reproduces the Lua keystream.
local function _resolve_native_chacha()
  local ok, openssl = pcall(require, "openssl")
  local encrypt = ok and type(openssl) == "table" and type(openssl.cipher) == "table"
    and openssl.cipher.encrypt
  if type(encrypt) ~= "function" then return false end
  local function native(key, nonce, counter, data)
    return encrypt("chacha20", data, key, _u32_le_bytes(counter) .. nonce)
  end
  local key = Bytes.from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
  local nonce = Bytes.from_hex("000000000000004a00000000")
  local probe = string.rep("\0", 80)
  local ran, got = pcall(native, key, nonce, 1, probe)
  if ran and got == ChaCha20Poly1305Pure.chacha20_xor(key, nonce, 1, probe) then return native end
  return false
end

function ChaCha20Poly1305Pure.keystream_backend()
  if ChaCha20Poly1305Pure._native == nil then
    ChaCha20Poly1305Pure._native = _resolve_native_chacha()
  end
  return ChaCha20Poly1305Pure._native and "native" or "lua"
end

function ChaCha20Poly1305Pure.chacha20(key, nonce, counter, data)
  assert(#key == 32 and #nonce == 12, "ChaCha20 key/nonce length invalid")
  if #data == 0 then return "" end
  if ChaCha20Poly1305Pure.keystream_backend() == "native" then
    local ok, out = pcall(ChaCha20Poly1305Pure._native, key, nonce, counter % _U32, data)
    if ok and type(out) == "string" and #out == #data then return out end
  end
  return ChaCha20Poly1305Pure.chacha20_xor(key, nonce, counter, data)
end

local _OTK_ZEROS = string.rep("\0", 32)

-- Poly1305 is linear in its blocks, so the AAD-less native AEAD can MAC our
-- (aad, ct): swap the last two data blocks a, b for x, y with
-- x*r + y == a*r + b + (L - L')/r (mod 2^130-5), L' being the (0, |C|) length
-- block native appends. On the Core 5 under Lua 5.1 it costs ~0.25 ms flat to
-- 1 KB vs ~0.1 ms + 0.6 us/byte for Lua Poly1305, crossing near 300 B.
ChaCha20Poly1305Pure.NATIVE_TAG_MIN_BYTES = 320

local function _resolve_native_tag()
  if ChaCha20Poly1305Pure.keystream_backend() ~= "native" then return false end
  local ok, openssl = pcall(require, "openssl")
  local bn = ok and type(openssl) == "table" and openssl.bn
  local got_evp, evp = pcall(function() return openssl.cipher.get("chacha20-poly1305") end)
  if type(bn) ~= "table" or not got_evp or not evp then return false end
  local get_tag = openssl.cipher.EVP_CTRL_GCM_GET_TAG or 16
  local set_tag = openssl.cipher.EVP_CTRL_GCM_SET_TAG or 17
  local P = bn.text(Bytes.from_hex("03fffffffffffffffffffffffffffffffb"))
  local T64, T128 = bn.text("\1" .. string.rep("\0", 8)), bn.text("\1" .. string.rep("\0", 16))
  local T129 = bn.add(T128, T128)
  local function le(s) return bn.text(s:reverse()) end
  local function le16(v)
    local be = bn.totext(v)
    return (string.rep("\0", 16 - #be) .. be):reverse()
  end

  local function forge(key, nonce, aad, ct)
    local data = aad .. _pad16(aad) .. ct .. _pad16(ct)
    local k = #data / 16
    if k < 2 then return nil end
    local rb = { ChaCha20Poly1305Pure.chacha20(key, nonce, 0, _OTK_ZEROS):byte(1, 16) }
    for i = 4, 16, 4 do rb[i] = rb[i] % 16 end
    for i = 5, 13, 4 do rb[i] = rb[i] - rb[i] % 4 end
    for i = 1, 16 do rb[i] = _char(rb[i]) end
    local r = le(table.concat(rb))
    if bn.compare(r, bn.number(8)) < 0 then return nil end
    local a = bn.add(le(data:sub(16 * k - 31, 16 * k - 16)), T128)
    local b = bn.add(le(data:sub(16 * k - 15)), T128)
    local e = bn.mod(bn.add(P, bn.sub(bn.number(#aad), bn.mul(bn.number(16 * k - #ct), T64))), P)
    local K = bn.addmod(bn.mulmod(a, r, P), bn.addmod(b, bn.mulmod(e, bn.invmod(r, P), P), P), P)
    -- lift K to the smallest T = K + m*P >= 2^128*(r+1); then y lands in [2^128, 2^128+r)
    local lo = bn.mul(T128, bn.add(r, bn.number(1)))
    local T = bn.add(K, bn.mul(bn.div(bn.add(bn.sub(lo, K), bn.sub(P, bn.number(1))), P), P))
    local x = bn.div(bn.sub(T, T128), r)
    local y = bn.sub(T, bn.mul(x, r))
    if bn.compare(x, T129) >= 0 or bn.compare(y, T128) < 0 or bn.compare(y, T129) >= 0 then return nil end
    return data:sub(1, 16 * k - 32) .. le16(bn.sub(x, T128)) .. le16(bn.sub(y, T128))
  end

  local native = {}
  function native.tag(key, nonce, aad, ct)
    local forged = forge(key, nonce, aad, ct)
    if not forged then return nil end
    local ctx = evp:encrypt_new()
    ctx:init(key, nonce)
    ctx:update(ChaCha20Poly1305Pure.chacha20(key, nonce, 1, forged))
    ctx:final()
    return ctx:ctrl(get_tag, 16)
  end
  function native.verify(key, nonce, aad, ct, tag)
    local forged = forge(key, nonce, aad, ct)
    if not forged then return nil end
    local ctx = evp:decrypt_new()
    ctx:init(key, nonce)
    ctx:ctrl(set_tag, tag)
    ctx:update(forged)
    return ctx:final() ~= nil
  end

  local key = Bytes.from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  local nonce = Bytes.from_hex("070000004041424344454647")
  local aad, ct = "\0\1\2\3", string.rep("\171", 40)
  local want = ChaCha20Poly1305Pure.auth_tag(key, nonce, ct, aad)
  local ran, tag, good, bad = pcall(function()
    return native.tag(key, nonce, aad, ct), native.verify(key, nonce, aad, ct, want),
      native.verify(key, nonce, aad, ct, want:reverse())
  end)
  if ran and tag == want and good == true and bad == false then return native end
  return false
end

function ChaCha20Poly1305Pure.tag_backend()
  if ChaCha20Poly1305Pure._tag == nil then
    ChaCha20Poly1305Pure._tag = _resolve_native_tag()
  end
  return ChaCha20Poly1305Pure._tag and "native" or "lua"
end

local function _use_native_tag(ciphertext)
  return #ciphertext >= ChaCha20Poly1305Pure.NATIVE_TAG_MIN_BYTES
    and ChaCha20Poly1305Pure.tag_backend() == "native"
end

function ChaCha20Poly1305Pure.encrypt(key, nonce, plaintext, aad)
  aad = aad or ""
  local ciphertext = ChaCha20Poly1305Pure.chacha20(key, nonce, 1, plaintext)
  if _use_native_tag(ciphertext) then
    local ok, tag = pcall(ChaCha20Poly1305Pure._tag.tag, key, nonce, aad, ciphertext)
    if ok and type(tag) == "string" and #tag == 16 then return ciphertext .. tag end
  end
  return ciphertext .. ChaCha20Poly1305Pure.auth_tag(key, nonce, ciphertext, aad)
end

function ChaCha20Poly1305Pure.auth_tag(key, nonce, ciphertext, aad)
  aad = aad or ""
  local otk = ChaCha20Poly1305Pure.chacha20(key, nonce, 0, _OTK_ZEROS)
  local mac_data = aad .. _pad16(aad) .. ciphertext .. _pad16(ciphertext) ..
    Bytes.uint_le(#aad, 8) .. Bytes.uint_le(#ciphertext, 8)
  return ChaCha20Poly1305Pure.poly1305_mac(mac_data, otk)
end

function ChaCha20Poly1305Pure.decrypt(key, nonce, ciphertext_and_tag, aad)
  assert(#ciphertext_and_tag >= 16, "ChaCha20-Poly1305 ciphertext is missing auth tag")
  local ciphertext = ciphertext_and_tag:sub(1, #ciphertext_and_tag - 16)
  local tag = ciphertext_and_tag:sub(#ciphertext_and_tag - 15)
  -- native may only accept; a native reject is rechecked in Lua
  local ok, verified = false, nil
  if _use_native_tag(ciphertext) then
    ok, verified = pcall(ChaCha20Poly1305Pure._tag.verify, key, nonce, aad or "", ciphertext, tag)
  end
  if not (ok and verified == true) then
    local expected = ChaCha20Poly1305Pure.auth_tag(key, nonce, ciphertext, aad or "")
    assert(tag == expected, "ChaCha20-Poly1305 authentication failed")
  end
  return ChaCha20Poly1305Pure.chacha20(key, nonce, 1, ciphertext)
end

-- SRP-6a with HAP parameters: RFC 3526 3072-bit prime, g=5, SHA-512.
local SRP = {}

SRP.N_BYTES = Bytes.from_hex(
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" ..
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" ..
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" ..
  "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" ..
  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" ..
  "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" ..
  "83655D23DCA3AD961C62F356208552BB9ED529077096966D" ..
  "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" ..
  "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" ..
  "DE2BCBF6955817183995497CEA956AE515D2261898FA0510" ..
  "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64" ..
  "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" ..
  "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B" ..
  "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C" ..
  "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31" ..
  "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
)
SRP.N = nil            -- bn, built lazily in SRP.init()
SRP.g = nil            -- bn, built lazily in SRP.init()
SRP._initialized = false
SRP._k_bytes = nil

-- Pure-Lua X25519 (RFC 7748) over GF(2^255-19).
-- Used because Control4's lua-openssl pkey.derive rejects Curve25519/OKP keys.
local X25519Pure = {}

-- 25519 field arithmetic on native openssl.bn (p = 2^255-19). Fast enough that
-- Ed25519 needs no fixed-base tables, sparing multi-MB of resident Lua tables.
local _bn                              -- openssl.bn (lazy)
local _P, _L, _D, _D2, _A24            -- curve constants (bn)
local _F0, _F1                         -- field 0/1 (bn)
local _B, _IDENT                       -- Ed25519 base point / identity (extended)
local _POW2B = { [0] = 1, 2, 4, 8, 16, 32, 64, 128 }

local function fadd(a, b) return _bn.addmod(a, b, _P) end
local function fsub(a, b) return _bn.submod(a, b, _P) end
local function fmul(a, b) return _bn.mulmod(a, b, _P) end
local function fsqr(a) return _bn.sqrmod(a, _P) end
local function finv(a) return _bn.invmod(a, _P) end

-- 32-byte little-endian <-> bn
local function le_to_bn(s) return _bn.text((s:reverse())) end
local function bn_to_le(v, len)
  len = len or 32
  local be = _bn.totext(v)
  if #be > len then be = be:sub(#be - len + 1) end
  if #be < len then be = string.rep("\0", len - #be) .. be end
  return (be:reverse())
end

-- Recover x from y with the given low-bit sign. Returns a bn, or nil.
local function _recover_x(y, sign)
  local y2 = fsqr(y)
  local u = fsub(y2, _F1)
  local v = fadd(fmul(_D, y2), _F1)
  local x2 = fmul(u, finv(v))
  if _bn.iszero(x2) then
    if sign == 1 then return nil end
    return _F0
  end
  local ok, x = pcall(_bn.sqrtmod, x2, _P)
  if not ok or x == nil then return nil end
  if not _bn.iszero(fsub(fsqr(x), x2)) then return nil end
  local isodd = _bn.isodd(x) and 1 or 0
  if isodd ~= sign then x = fsub(_P, x) end
  return x
end

-- Build all bn constants once (needs openssl; controller always has it).
local function _ensure_curve()
  if _P then return _bn, _P, _L end
  local ok, ossl = pcall(require, "openssl")
  assert(ok and ossl and ossl.bn, "openssl.bn is required for X25519/Ed25519 arithmetic")
  _bn = ossl.bn
  _P = _bn.text(Bytes.from_hex("7f" .. ("ff"):rep(30) .. "ed"))
  _L = _bn.text(Bytes.from_hex("10" .. ("00"):rep(15) .. "14def9dea2f79cd65812631a5cf5d3ed"))
  _F0 = _bn.number(0)
  _F1 = _bn.number(1)
  _A24 = _bn.number(121665)
  _D = fmul(fsub(_F0, _bn.number(121665)), finv(_bn.number(121666)))
  _D2 = fadd(_D, _D)
  local by = fmul(_bn.number(4), finv(_bn.number(5)))
  local bx = _recover_x(by, 0)
  _B = { X = bx, Y = by, Z = _F1, T = fmul(bx, by) }
  _IDENT = { X = _F0, Y = _F1, Z = _F1, T = _F0 }
  return _bn, _P, _L
end

-- Bit t of a 32-byte little-endian scalar.
local function _le_bit(bytes, t)
  return math.floor((bytes[math.floor(t / 8) + 1] or 0) / _POW2B[t % 8]) % 2
end

-- ===== X25519 (Montgomery ladder, RFC 7748) =====
function X25519Pure.mul(k_bytes, u_bytes)
  _ensure_curve()
  local ub = { u_bytes:byte(1, 32) }
  ub[32] = ub[32] % 128
  local ustr = {}
  for i = 1, 32 do ustr[i] = string.char(ub[i]) end
  local x1 = le_to_bn(table.concat(ustr))

  local kb = { k_bytes:byte(1, 32) }
  kb[1] = kb[1] - (kb[1] % 8)
  kb[32] = kb[32] % 64 + 64

  local x2, z2 = _F1, _F0
  local x3, z3 = x1, _F1
  local swap = 0
  for t = 254, 0, -1 do
    local kt = _le_bit(kb, t)
    swap = (swap + kt) % 2
    if swap == 1 then x2, x3 = x3, x2; z2, z3 = z3, z2 end
    swap = kt
    local a = fadd(x2, z2)
    local aa = fsqr(a)
    local b = fsub(x2, z2)
    local bb = fsqr(b)
    local e = fsub(aa, bb)
    local c = fadd(x3, z3)
    local d = fsub(x3, z3)
    local da = fmul(d, a)
    local cb = fmul(c, b)
    x3 = fsqr(fadd(da, cb))
    z3 = fmul(x1, fsqr(fsub(da, cb)))
    x2 = fmul(aa, bb)
    z2 = fmul(e, fadd(aa, fmul(_A24, e)))
  end
  if swap == 1 then x2, x3 = x3, x2; z2, z3 = z3, z2 end
  -- A low-order / degenerate peer point yields z2 == 0, where finv() has no
  -- inverse and would throw. RFC 7748 defines the shared output as all-zeros
  -- here, so return that instead of crashing the pairing thread.
  if _bn.iszero(z2) then return string.rep("\0", 32) end
  return bn_to_le(fmul(x2, finv(z2)), 32)
end

-- Base point u=9 in little-endian
X25519Pure.BASE_POINT = string.char(9) .. string.rep("\0", 31)

local Ed25519Pure = {}

local function _sha512_bytes(data)
  if Ed25519Pure._sha512 then
    return Ed25519Pure._sha512(data)
  end

  if has_c4() and C4.Hash then
    local result, err = C4:Hash("SHA512", data, {
      return_encoding = "NONE",
      data_encoding = "NONE",
    })
    assert(not err, err)
    return result
  end

  local ok, openssl = pcall(require, "openssl")
  assert(ok, "openssl is required for SHA-512")
  local ctx = openssl.digest.new("sha512")
  assert(ctx, "SHA-512 not available in openssl.digest")
  ctx:update(data)
  local digest = ctx:final()
  -- Some lua-openssl builds return the digest as a hex string; normalize to raw.
  if type(digest) == "string" and #digest == 128 then
    digest = (digest:gsub("..", function(cc) return string.char(tonumber(cc, 16)) end))
  end
  return digest
end

-- Ed25519 (RFC 8032) on native openssl.bn. Extended twisted-Edwards coordinates,
-- variable-base double-and-add scalar multiplication (no precomputed tables),
-- point decompression via bn.sqrtmod. SHA-512 stays native via _sha512_bytes.
local function _point_add(pp, qp)
  local a = fmul(fsub(pp.Y, pp.X), fsub(qp.Y, qp.X))
  local b = fmul(fadd(pp.Y, pp.X), fadd(qp.Y, qp.X))
  local c = fmul(fmul(pp.T, qp.T), _D2)
  local zz = fmul(pp.Z, qp.Z)
  local d = fadd(zz, zz)
  local e = fsub(b, a)
  local f = fsub(d, c)
  local g = fadd(d, c)
  local h = fadd(b, a)
  return { X = fmul(e, f), Y = fmul(g, h), Z = fmul(f, g), T = fmul(e, h) }
end

local function _point_double(pp)
  local a = fsqr(pp.X)
  local b = fsqr(pp.Y)
  local z2 = fsqr(pp.Z)
  local c = fadd(z2, z2)
  local d = fsub(_F0, a)
  local e = fsub(fsub(fsqr(fadd(pp.X, pp.Y)), a), b)
  local g = fadd(d, b)
  local f = fsub(g, c)
  local h = fsub(d, b)
  return { X = fmul(e, f), Y = fmul(g, h), Z = fmul(f, g), T = fmul(e, h) }
end

-- 0..15 multiples of a point, for 4-bit fixed-window scalar multiplication
local function _point_window(point)
  local t = { [0] = _IDENT, point }
  for i = 2, 15 do t[i] = _point_add(t[i - 1], point) end
  return t
end

local _B_WINDOW

local function _nibble(bytes, j)
  local b = bytes[math.floor(j / 2) + 1]
  if j % 2 == 0 then return b % 16 end
  return math.floor(b / 16)
end

-- sum of [s]P over (window, 32-byte LE scalar) pairs, sharing the doublings
-- (Shamir's trick when given two pairs)
local function _multi_scalar_mult(pairs)
  local digits = {}
  for i = 1, #pairs do digits[i] = { pairs[i][2]:byte(1, 32) } end
  local r = _IDENT
  for j = 63, 0, -1 do
    if r ~= _IDENT then
      r = _point_double(_point_double(_point_double(_point_double(r))))
    end
    for i = 1, #pairs do
      local d = _nibble(digits[i], j)
      if d ~= 0 then
        r = (r == _IDENT) and pairs[i][1][d] or _point_add(r, pairs[i][1][d])
      end
    end
  end
  return r
end

local function _scalar_mult(point, scalar_le)
  _ensure_curve()
  local window
  if point == _B then
    _B_WINDOW = _B_WINDOW or _point_window(_B)
    window = _B_WINDOW
  else
    window = _point_window(point)
  end
  return _multi_scalar_mult({ { window, scalar_le } })
end

local function _point_equal(pp, qp)
  return _bn.iszero(fsub(fmul(pp.X, qp.Z), fmul(qp.X, pp.Z)))
     and _bn.iszero(fsub(fmul(pp.Y, qp.Z), fmul(qp.Y, pp.Z)))
end

local function _encode_point(pt)
  local zi = finv(pt.Z)
  local x = fmul(pt.X, zi)
  local y = fmul(pt.Y, zi)
  local s = bn_to_le(y, 32)
  local b = { s:byte(1, 32) }
  b[32] = b[32] % 128 + (_bn.isodd(x) and 128 or 0)
  local o = {}
  for i = 1, 32 do o[i] = string.char(b[i]) end
  return table.concat(o)
end

local function _decode_point(s)
  if type(s) ~= "string" or #s ~= 32 then return nil end
  local b = { s:byte(1, 32) }
  local sign = math.floor(b[32] / 128)
  b[32] = b[32] % 128
  local yb = {}
  for i = 1, 32 do yb[i] = string.char(b[i]) end
  local y = le_to_bn(table.concat(yb))
  if _bn.compare(y, _P) >= 0 then return nil end
  local x = _recover_x(y, sign)
  if x == nil then return nil end
  return { X = x, Y = y, Z = _F1, T = fmul(x, y) }
end

local function _clamp(h32)
  local b = { h32:byte(1, 32) }
  b[1] = b[1] - (b[1] % 8)
  b[32] = b[32] % 64 + 64
  local o = {}
  for i = 1, 32 do o[i] = string.char(b[i]) end
  return table.concat(o)
end

-- hash (64-byte LE) reduced mod L
local function _hash_scalar(bytes64)
  return _bn.mod(le_to_bn(bytes64), _L)
end

function Ed25519Pure.public_key_from_private(private_key)
  _ensure_curve()
  local h = _sha512_bytes(private_key)
  local a_le = _clamp(h:sub(1, 32))
  return _encode_point(_scalar_mult(_B, a_le))
end

function Ed25519Pure.expand_private_key(private_key, public_key)
  assert(type(private_key) == "string" and #private_key == 32, "Ed25519 private key must be 32 bytes")
  _ensure_curve()
  local h = _sha512_bytes(private_key)
  local a_le = _clamp(h:sub(1, 32))
  return {
    private_key = private_key,
    scalar = le_to_bn(a_le),
    scalar_le = a_le,
    prefix = h:sub(33, 64),
    public_key = public_key or _encode_point(_scalar_mult(_B, a_le)),
  }
end

function Ed25519Pure.sign_expanded(expanded, message)
  assert(type(expanded) == "table", "expanded Ed25519 private key is required")
  assert(type(expanded.public_key) == "string" and #expanded.public_key == 32, "expanded Ed25519 public key is invalid")
  assert(type(expanded.prefix) == "string" and #expanded.prefix == 32, "expanded Ed25519 prefix is invalid")
  _ensure_curve()
  local a = expanded.scalar or le_to_bn(expanded.scalar_le)
  local r = _hash_scalar(_sha512_bytes(expanded.prefix .. message))
  local R = _encode_point(_scalar_mult(_B, bn_to_le(r, 32)))
  local k = _hash_scalar(_sha512_bytes(R .. expanded.public_key .. message))
  local S = _bn.addmod(r, _bn.mulmod(k, a, _L), _L)
  return R .. bn_to_le(S, 32)
end

function Ed25519Pure.verify(public_key, signature, message)
  _ensure_curve()
  if type(signature) ~= "string" or #signature ~= 64 then return false end
  local R = signature:sub(1, 32)
  local Rpt = _decode_point(R)
  if not Rpt then return false end
  local A = _decode_point(public_key)
  if not A then return false end
  local S = le_to_bn(signature:sub(33, 64))
  if _bn.compare(S, _L) >= 0 then return false end
  local k = _hash_scalar(_sha512_bytes(R .. public_key .. message))
  -- [S]B == R + [k]A, checked as [S]B + [k](-A) == R in one shared pass
  local neg_a = { X = fsub(_F0, A.X), Y = A.Y, Z = A.Z, T = fsub(_F0, A.T) }
  _B_WINDOW = _B_WINDOW or _point_window(_B)
  local sum = _multi_scalar_mult({
    { _B_WINDOW, bn_to_le(S, 32) },
    { _point_window(neg_a), bn_to_le(k, 32) },
  })
  return _point_equal(sum, Rpt)
end

function SRP.sha512(data)
  return _sha512_bytes(data)
end

local function srp_xor_bytes(a, b)
  assert(#a == #b, "XOR operands must be equal length")
  local out = {}
  for i = 1, #a do
    out[i] = string.char(Bit32.bxor(a:byte(i), b:byte(i)))
  end
  return table.concat(out)
end

-- SRP-3072 bignums run on native openssl.bn (powmod / mulmod / submod).
local function _srp_bn()
  _ensure_curve()
  return _bn
end
local function _srp_to_bytes(v, len)
  local be = _bn.totext(v)
  if #be > len then be = be:sub(#be - len + 1) end
  if #be < len then be = string.rep("\0", len - #be) .. be end
  return be
end

function SRP.init()
  if SRP._initialized then return end
  local bn = _srp_bn()
  SRP.N = bn.text(SRP.N_BYTES)
  SRP.g = bn.number(5)
  SRP._k_bytes = SRP.sha512(SRP.N_BYTES .. _srp_to_bytes(SRP.g, 384))
  SRP._initialized = true
end

function SRP.compute_x(salt, pin)
  local inner = SRP.sha512("Pair-Setup:" .. tostring(pin))
  return _srp_bn().text(SRP.sha512(salt .. inner))
end

function SRP.compute_A(a_bytes)
  SRP.init()
  local bn = _srp_bn()
  return _srp_to_bytes(bn.powmod(SRP.g, bn.text(a_bytes), SRP.N), 384)
end

function SRP.compute_u(A_bytes, B_bytes)
  return _srp_bn().text(SRP.sha512(A_bytes .. B_bytes))
end

function SRP.compute_session_key(B_bytes, a_bytes, x, u)
  SRP.init()
  local bn = _srp_bn()
  local N = SRP.N
  local B_big = bn.text(B_bytes)
  -- RFC 5054 2.6: abort if B % N == 0 or u == 0.
  if bn.iszero(bn.mod(B_big, N)) then error("SRP: server public value B is 0 mod N", 2) end
  if bn.iszero(u) then error("SRP: scrambling parameter u is 0", 2) end
  local a = bn.text(a_bytes)
  local k_big = bn.text(SRP._k_bytes)
  Log.debug("Pair-Setup M3 progress: SRP g^x started")
  local gx = bn.powmod(SRP.g, x, N)
  Log.debug("Pair-Setup M3 progress: SRP g^x computed")
  local kgx = bn.mulmod(k_big, gx, N)
  local Bkgx = bn.submod(B_big, kgx, N)
  local exp = bn.add(a, bn.mul(u, x))
  Log.debug("Pair-Setup M3 progress: SRP shared secret started")
  local S = bn.powmod(Bkgx, exp, N)
  Log.debug("Pair-Setup M3 progress: SRP shared secret computed")
  return SRP.sha512(bn.totext(S))
end

function SRP.compute_M1(A_bytes, B_bytes, K, salt)
  SRP.init()
  local bn = _srp_bn()
  local H_N = SRP.sha512(SRP.N_BYTES)
  local H_g = SRP.sha512(bn.totext(SRP.g))
  local H_I = SRP.sha512("Pair-Setup")
  return SRP.sha512(srp_xor_bytes(H_N, H_g) .. H_I .. salt .. A_bytes .. B_bytes .. K)
end

function SRP.verify_M2(A_bytes, M1, K, atv_M2)
  return SRP.sha512(A_bytes .. M1 .. K) == atv_M2
end

return {
  Bit32 = Bit32,
  ChaCha20Poly1305Pure = ChaCha20Poly1305Pure,
  SRP = SRP,
  X25519Pure = X25519Pure,
  _bn = _bn,
  _P = _P,
  _L = _L,
  fadd = fadd,
  fsub = fsub,
  fmul = fmul,
  fsqr = fsqr,
  finv = finv,
  le_to_bn = le_to_bn,
  bn_to_le = bn_to_le,
  _ensure_curve = _ensure_curve,
  Ed25519Pure = Ed25519Pure,
  _sha512_bytes = _sha512_bytes,
  _clamp = _clamp,
}
