dofile("tests/compat_bit32.lua")
if not pcall(require, "openssl") then
  package.loaded.openssl = dofile("tests/openssl_ffi.lua") or nil
end
local Driver = dofile("driver.lua")

Driver.Companion.record_history = true

local function assert_eq(actual, expected, label)
  if actual ~= expected then
    error(string.format("%s: expected %s, got %s", label or "assert_eq", tostring(expected), tostring(actual)), 2)
  end
end

local function assert_table_has(table_value, key, expected)
  assert(table_value ~= nil, "table is nil")
  assert_eq(table_value[key], expected, "field " .. tostring(key))
end

local function bytes_range(first_value, last_value)
  local out = {}
  for value = first_value, last_value do
    out[#out + 1] = string.char(value)
  end
  return table.concat(out)
end

local function dns_name(name)
  local out = {}
  for label in tostring(name):gmatch("[^%.]+") do
    out[#out + 1] = string.char(#label)
    out[#out + 1] = label
  end
  out[#out + 1] = "\0"
  return table.concat(out)
end

local function u16be(value)
  return string.char(math.floor(value / 0x100) % 0x100, value % 0x100)
end

local function u32be(value)
  return u16be(math.floor(value / 0x10000) % 0x10000) .. u16be(value % 0x10000)
end

local function dns_txt(items)
  local out = {}
  for _, item in ipairs(items) do
    out[#out + 1] = string.char(#item) .. item
  end
  return table.concat(out)
end

local function assert_contains(list, expected, label)
  for _, value in ipairs(list) do
    if value == expected then
      return
    end
  end
  error((label or "assert_contains") .. ": missing " .. tostring(expected), 2)
end

local function xor_bytes(a, b)
  assert_eq(#a, #b, "xor byte length")
  local out = {}
  for i = 1, #a do
    local x, y, r, bit = a:byte(i), b:byte(i), 0, 1
    while bit < 256 do
      if (x % (bit * 2) >= bit) ~= (y % (bit * 2) >= bit) then
        r = r + bit
      end
      bit = bit * 2
    end
    out[i] = string.char(r)
  end
  return table.concat(out)
end

local REAL_SHA512
do
  local ok, openssl = pcall(require, "openssl")
  if ok and openssl and openssl.digest then
    REAL_SHA512 = function(data)
      local ctx = openssl.digest.new("sha512")
      ctx:update(data)
      local digest = ctx:final()
      if type(digest) == "string" and #digest == 128 then
        digest = (digest:gsub("..", function(cc) return string.char(tonumber(cc, 16)) end))
      end
      return digest
    end
  end
end

local function sha512_fallback(data, context)
  if REAL_SHA512 then return REAL_SHA512(data) end
  error(context .. ": no canned digest for SHA-512 input of length " .. tostring(#data) ..
    " and lua-openssl is not installed to hash it for real")
end

local function with_fake_openssl(fake, fn)
  local old_openssl = Driver.OpenSSLCrypto.openssl
  local old_c4 = C4
  Driver.OpenSSLCrypto.openssl = fake
  C4 = nil
  local ok, err = pcall(fn)
  Driver.OpenSSLCrypto.openssl = old_openssl
  C4 = old_c4
  if not ok then
    error(err, 2)
  end
end

local ED25519_VECTOR_SEED = Driver.Bytes.from_hex(
  "9d61b19deffd5a60ba844af492ec2cc4" ..
  "4449c5697b326919703bac031cae7f60"
)
local ED25519_VECTOR_PUBLIC = Driver.Bytes.from_hex(
  "d75a980182b10ab7d54bfed3c964073a" ..
  "0ee172f3daa62325af021a68f707511a"
)
local ED25519_VECTOR_SIGNATURE = Driver.Bytes.from_hex(
  "e5564300c360ac729086e2cc806e828a" ..
  "84877f1eb8e5d974d873e06522490155" ..
  "5fb8821590a33bacc61e39701cf9b46b" ..
  "d25bf5f0595bbe24655141438e7a100b"
)
local ED25519_VECTOR_HASH_SEED = Driver.Bytes.from_hex(
  "357c83864f2833cb427a2ef1c00a013c" ..
  "fdff2768d980c0a3a520f006904de90f" ..
  "9b4f0afe280b746a778684e754425020" ..
  "57b7473a03f08f96f5a38e9287e01f8f"
)
local ED25519_VECTOR_HASH_PREFIX = Driver.Bytes.from_hex(
  "b6b19cd8e0426f5983fa112d89a143aa" ..
  "97dab8bc5deb8d5b6253c928b65272f4" ..
  "044098c2a990039cde5b6a4818df0bfb" ..
  "6e40dc5dee54248032962323e701352d"
)
local ED25519_VECTOR_HASH_CHALLENGE = Driver.Bytes.from_hex(
  "2771062b6b536fe7ffbdda0320c3827b" ..
  "035df10d284df3f08222f04dbca7a4c2" ..
  "0ef15bdc988a22c7207411377c33f2ac" ..
  "09b1e86a046234283768ee7ba03c0e9f"
)

local function with_ed25519_vector_sha512(fn)
  local old_sha512 = Driver.Ed25519Pure._sha512
  Driver.Ed25519Pure._sha512 = function(data)
    if data == ED25519_VECTOR_SEED then return ED25519_VECTOR_HASH_SEED end
    if data == ED25519_VECTOR_HASH_SEED:sub(33, 64) then return ED25519_VECTOR_HASH_PREFIX end
    if data == ED25519_VECTOR_SIGNATURE:sub(1, 32) .. ED25519_VECTOR_PUBLIC then return ED25519_VECTOR_HASH_CHALLENGE end
    return sha512_fallback(data, "Ed25519 vector")
  end
  local ok, err = pcall(fn)
  Driver.Ed25519Pure._sha512 = old_sha512
  if not ok then error(err, 2) end
end

local function with_crypto_self_test_sha512(fn)
  local old_sha512 = Driver.Ed25519Pure._sha512
  local sha512_by_input = {
    [Driver.Bytes.from_hex("5d534f363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363664617461")] =
      Driver.Bytes.from_hex("d0947c5eb5f35336fba826c132ba7bce1834f80e43a89dffdc9eac56a2bebfc2154009913b000c58e9a75590bf8bcdf11c551088277c150c781c1387b13c64a0"),
    [Driver.Bytes.from_hex("3739255c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5cd0947c5eb5f35336fba826c132ba7bce1834f80e43a89dffdc9eac56a2bebfc2154009913b000c58e9a75590bf8bcdf11c551088277c150c781c1387b13c64a0")] =
      Driver.Bytes.from_hex("3c5953a18f7303ec653ba170ae334fafa08e3846f2efe317b87efce82376253cb52a8c31ddcde5a3a2eee183c2b34cb91f85e64ddbc325f7692b199473579c58"),
    [Driver.Bytes.from_hex("363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363664617461")] =
      Driver.Bytes.from_hex("c78669845f0e0d03c8680c8f282589ebd4c6162fc38cb3713808509f204c49949ff57122424bca1ab74a80fc733d97f2cd47d0aefee21b6afc46b78bcd26b103"),
    [Driver.Bytes.from_hex("5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5cc78669845f0e0d03c8680c8f282589ebd4c6162fc38cb3713808509f204c49949ff57122424bca1ab74a80fc733d97f2cd47d0aefee21b6afc46b78bcd26b103")] =
      Driver.Bytes.from_hex("768c8b8791fd5a59d1cd1edb860054d746b181926b0551bcff4bd4e135f4bbc89e395f9f250f8b582ebe92d3ff63dd401d3ab2af85790b24ecd92dce7466c16d"),
    [Driver.Bytes.from_hex("66575f441b6053445f504f1b735855444f46421b65575a423636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")] =
      Driver.Bytes.from_hex("7273d1b04c7e6dd1d7520635ddff69eea41f761386aa24322e9d73ad0236f6aa40af7f4a76cfc0e0703b5fb543cd5f363a4049b4820e1925f1085e5ebbddb2a6"),
    [Driver.Bytes.from_hex("0c3d352e710a392e353a257119323f2e252c28710f3d30285c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c7273d1b04c7e6dd1d7520635ddff69eea41f761386aa24322e9d73ad0236f6aa40af7f4a76cfc0e0703b5fb543cd5f363a4049b4820e1925f1085e5ebbddb2a6")] =
      Driver.Bytes.from_hex("490d7d582bd5f56ac0b28825d324232159c13826cfcd091ed2cf20972cba9517a761d0b079e06dbb1ab1ad9c1687e9becdf7eebe45e00091c8616fc4b87921fd"),
    [Driver.Bytes.from_hex("7f3b4b6e1de3c35cf684be13e51215176ff70e10f9fb3f28e4f916a11a8ca3219157e6864fd65b8d2c879baa20b1df88fbc1d88873d636a7fe5759f28e4f17cb36363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636363636506169722d5665726966792d456e63727970742d496e666f01")] =
      Driver.Bytes.from_hex("3ec8c760fe456d469e30095c3707ac17a9d7500b5f88c6cede0f0fdfdd0e668abb20a17a2293ddc030ce6297b1eb41a68d2c48764bf63eccedb8dd2d655c613f"),
    [Driver.Bytes.from_hex("155121047789a9369ceed4798f787f7d059d647a939155428e937ccb70e6c94bfb3d8cec25bc31e746edf1c04adbb5e291abb2e219bc5ccd943d3398e4257da15c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c3ec8c760fe456d469e30095c3707ac17a9d7500b5f88c6cede0f0fdfdd0e668abb20a17a2293ddc030ce6297b1eb41a68d2c48764bf63eccedb8dd2d655c613f")] =
      Driver.Bytes.from_hex("faf9f3558a8ed1e45219bd94fb6d27e5b43a1bc861157fc2a0d291d8e3df410a50891da5d6730734836ff9391b671ae4faf1635c2005250f6fb03a7659af9abd"),
  }

  Driver.Ed25519Pure._sha512 = function(data)
    if data == ED25519_VECTOR_SEED then return ED25519_VECTOR_HASH_SEED end
    if data == ED25519_VECTOR_HASH_SEED:sub(33, 64) then return ED25519_VECTOR_HASH_PREFIX end
    if data == ED25519_VECTOR_SIGNATURE:sub(1, 32) .. ED25519_VECTOR_PUBLIC then return ED25519_VECTOR_HASH_CHALLENGE end
    if #data == 132 and data:sub(-4) == "data" and data:byte(1) == 0x5d then
      return Driver.Bytes.from_hex("d0947c5eb5f35336fba826c132ba7bce1834f80e43a89dffdc9eac56a2bebfc2154009913b000c58e9a75590bf8bcdf11c551088277c150c781c1387b13c64a0")
    end
    if #data == 192 and data:sub(1, 3) == "79%" then
      return Driver.Bytes.from_hex("3c5953a18f7303ec653ba170ae334fafa08e3846f2efe317b87efce82376253cb52a8c31ddcde5a3a2eee183c2b34cb91f85e64ddbc325f7692b199473579c58")
    end
    if #data == 132 and data:sub(-4) == "data" and data:byte(1) == 0x36 then
      return Driver.Bytes.from_hex("c78669845f0e0d03c8680c8f282589ebd4c6162fc38cb3713808509f204c49949ff57122424bca1ab74a80fc733d97f2cd47d0aefee21b6afc46b78bcd26b103")
    end
    if #data == 192 and data:sub(1, 4) == string.rep("\\", 4) then
      return Driver.Bytes.from_hex("768c8b8791fd5a59d1cd1edb860054d746b181926b0551bcff4bd4e135f4bbc89e395f9f250f8b582ebe92d3ff63dd401d3ab2af85790b24ecd92dce7466c16d")
    end
    if #data == 160 and data:sub(-32) == Driver.Bytes.from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f") then
      return Driver.Bytes.from_hex("7273d1b04c7e6dd1d7520635ddff69eea41f761386aa24322e9d73ad0236f6aa40af7f4a76cfc0e0703b5fb543cd5f363a4049b4820e1925f1085e5ebbddb2a6")
    end
    if #data == 192 and data:sub(1, 3) == Driver.Bytes.from_hex("0c3d35") then
      return Driver.Bytes.from_hex("490d7d582bd5f56ac0b28825d324232159c13826cfcd091ed2cf20972cba9517a761d0b079e06dbb1ab1ad9c1687e9becdf7eebe45e00091c8616fc4b87921fd")
    end
    if #data == 153 and data:sub(-25) == "Pair-Verify-Encrypt-Info" .. string.char(1) then
      return Driver.Bytes.from_hex("3ec8c760fe456d469e30095c3707ac17a9d7500b5f88c6cede0f0fdfdd0e668abb20a17a2293ddc030ce6297b1eb41a68d2c48764bf63eccedb8dd2d655c613f")
    end
    if #data == 192 and data:sub(1, 3) == Driver.Bytes.from_hex("155121") then
      return Driver.Bytes.from_hex("faf9f3558a8ed1e45219bd94fb6d27e5b43a1bc861157fc2a0d291d8e3df410a50891da5d6730734836ff9391b671ae4faf1635c2005250f6fb03a7659af9abd")
    end
    local digest = sha512_by_input[data]
    if digest then return digest end
    return sha512_fallback(data, "crypto self-test")
  end
  local ok, err = pcall(fn)
  Driver.Ed25519Pure._sha512 = old_sha512
  if not ok then error(err, 2) end
end

local function make_fake_openssl(options)
  options = options or {}
  local calls = {}
  local x25519_publics = {
    string.rep("A", 32),
    string.rep("B", 32),
  }
  local x25519_index = 0

  local function record(value)
    calls[#calls + 1] = value
  end

  local function make_public_key(kind, raw)
    return {
      kind = kind,
      export = function(_, format, raw_flag)
        record("pkey.export:" .. tostring(format) .. ":" .. tostring(raw_flag))
        assert_eq(format, "der", "public export format")
        assert_eq(raw_flag, false, "public export raw flag")
        return string.rep("\0", 12) .. raw
      end,
      verify = function(_, data, signature)
        record("evp_pkey:verify")
        if options.expected_verify_data then
          assert_eq(data, options.expected_verify_data, "verify data")
        end
        if options.expected_verify_signature then
          assert_eq(signature, options.expected_verify_signature, "verify signature")
        end
        return true
      end,
    }
  end

  local function make_private_key(kind, raw)
    return {
      kind = kind,
      get_public = function()
        record("evp_pkey:get_public")
        return make_public_key(kind .. ":public", raw)
      end,
      sign = function(_, data)
        record("evp_pkey:sign")
        if options.expected_sign_data then
          assert_eq(data, options.expected_sign_data, "sign data")
        end
        return options.signature or "signature"
      end,
    }
  end

  local fake = {
    calls = calls,
    pkey = {
      read = function(input, private, format)
        record("pkey.read:" .. tostring(private) .. ":" .. tostring(format))
        assert_eq(format, "der", "pkey.read format")
        if private then
          assert_eq(input:sub(1, 8), Driver.Bytes.from_hex("302e020100300506"), "private key DER prefix")
          return make_private_key("read-private", string.rep("P", 32))
        end
        assert_eq(input:sub(1, 6), Driver.Bytes.from_hex("302a30050603"), "public key DER prefix")
        return make_public_key("read-public", input:sub(#input - 31))
      end,
      ctx_new = function(algorithm)
        record("pkey.ctx_new:" .. tostring(algorithm))
        return {
          keygen = function()
            record("pkey.ctx:keygen:" .. tostring(algorithm))
            if algorithm == "X25519" then
              x25519_index = x25519_index + 1
              return make_private_key("x25519-private", x25519_publics[x25519_index] or string.rep("C", 32))
            end
            assert_eq(algorithm, "ED25519", "ctx_new algorithm")
            return make_private_key("ed25519-private", string.rep("E", 32))
          end,
        }
      end,
      derive = function(private_key, peer_key)
        record("pkey.derive")
        assert(private_key.kind:match("private"), "derive expected private key")
        assert(peer_key.kind:match("public"), "derive expected public key")
        return string.rep("S", 32)
      end,
    },
    bn = {
      text = function(value)
        record("bn.text:" .. tostring(#value))
        return {
          bytes = value,
        }
      end,
      powmod = function(base, exponent, modulus)
        record("bn.powmod")
        assert_eq(base.bytes, "\5", "bn powmod base")
        assert_eq(exponent.bytes, "\3", "bn powmod exponent")
        assert_eq(#modulus.bytes, 384, "bn powmod modulus")
        return {
          bytes = string.char(125),
        }
      end,
      totext = function(value)
        record("bn.totext")
        return value.bytes
      end,
    },
    hmac = {
      hmac = function(digest, message, key, raw)
        record("hmac.hmac:" .. tostring(digest) .. ":" .. tostring(raw))
        assert_eq(digest, "sha512", "hmac digest")
        assert_eq(raw, true, "hmac raw flag")
        assert(type(message) == "string", "hmac message")
        assert(type(key) == "string", "hmac key")
        if key == "key" and message == "data" then
          return Driver.Bytes.from_hex(
            "3c5953a18f7303ec653ba170ae334fafa08e3846f2efe317b87efce82376253c" ..
            "b52a8c31ddcde5a3a2eee183c2b34cb91f85e64ddbc325f7692b199473579c58"
          )
        end
        if key == "Pair-Verify-Encrypt-Salt" and
            message == Driver.Bytes.from_hex("000102030405060708090a0b0c0d0e0f" ..
              "101112131415161718191a1b1c1d1e1f") then
          return Driver.Bytes.from_hex(
            "490d7d582bd5f56ac0b28825d324232159c13826cfcd091ed2cf20972cba9517" ..
            "a761d0b079e06dbb1ab1ad9c1687e9becdf7eebe45e00091c8616fc4b87921fd"
          )
        end
        if key == Driver.Bytes.from_hex(
            "490d7d582bd5f56ac0b28825d324232159c13826cfcd091ed2cf20972cba9517" ..
            "a761d0b079e06dbb1ab1ad9c1687e9becdf7eebe45e00091c8616fc4b87921fd"
          ) and message == "Pair-Verify-Encrypt-Info\1" then
          return Driver.Bytes.from_hex(
            "faf9f3558a8ed1e45219bd94fb6d27e5b43a1bc861157fc2a0d291d8e3df410a" ..
            "50891da5d6730734836ff9391b671ae4faf1635c2005250f6fb03a7659af9abd"
          )
        end
        return string.rep("H", 64)
      end,
    },
    rand = {
      bytes = function(n)
        record("rand.bytes:" .. tostring(n))
        return string.rep("R", n)
      end,
    },
  }

  return fake
end

local tests = {}

function tests.frame_roundtrip()
  local frame = Driver.CompanionFrame.encode(0x08, "abc")
  assert_eq(Driver.Bytes.hex(frame), "08000003616263", "frame hex")

  local decoded, rest = Driver.CompanionFrame.try_decode(frame .. "tail")
  assert_eq(decoded.frame_type, 0x08, "frame type")
  assert_eq(decoded.length, 3, "frame length")
  assert_eq(decoded.payload, "abc", "frame payload")
  assert_eq(rest, "tail", "frame rest")
end

function tests.mdns_parses_companion_srv_port()
  local service = "_companion-link._tcp.local"
  local instance = "Office Apple TV._companion-link._tcp.local"
  local question = dns_name(service) .. u16be(12) .. u16be(0x8001)
  local ptr_rdata = dns_name(instance)
  local srv_rdata = u16be(0) .. u16be(0) .. u16be(49222) .. dns_name("Office-Apple-TV.local")
  local response = table.concat({
    u16be(0), u16be(0x8400), u16be(1), u16be(2), u16be(0), u16be(0),
    question,
    string.char(0xC0, 0x0C), u16be(12), u16be(1), u32be(120), u16be(#ptr_rdata), ptr_rdata,
    dns_name(instance), u16be(33), u16be(1), u32be(120), u16be(#srv_rdata), srv_rdata,
  })

  assert_eq(Driver.MDNS.parse_service_port(response, Driver.MDNS.SERVICE), 49222, "companion SRV port")
end

function tests.mdns_parses_mrp_srv_port()
  local service = "_mediaremotetv._tcp.local"
  local instance = "Office Apple TV._mediaremotetv._tcp.local"
  local question = dns_name(service) .. u16be(12) .. u16be(0x8001)
  local ptr_rdata = dns_name(instance)
  local srv_rdata = u16be(0) .. u16be(0) .. u16be(49154) .. dns_name("Office-Apple-TV.local")
  local response = table.concat({
    u16be(0), u16be(0x8400), u16be(1), u16be(2), u16be(0), u16be(0),
    question,
    string.char(0xC0, 0x0C), u16be(12), u16be(1), u32be(120), u16be(#ptr_rdata), ptr_rdata,
    dns_name(instance), u16be(33), u16be(1), u32be(120), u16be(#srv_rdata), srv_rdata,
  })

  assert_eq(Driver.MDNS.parse_service_port(response, service), 49154, "mrp SRV port")
  assert_eq(Driver.MDNS.parse_service_port(response, Driver.MDNS.SERVICE), nil, "mrp response is not companion port")
end

function tests.mdns_parses_airplay_srv_and_txt()
  local service = "_airplay._tcp.local"
  local instance = "Office Apple TV._airplay._tcp.local"
  local question = dns_name(service) .. u16be(12) .. u16be(0x8001)
  local ptr_rdata = dns_name(instance)
  local srv_rdata = u16be(0) .. u16be(0) .. u16be(7000) .. dns_name("Office-Apple-TV.local")
  local txt_rdata = dns_txt({
    "deviceid=AA:BB:CC:DD:EE:FF",
    "features=0x4A7FDFD5,0x3C155FDE",
    "model=AppleTV14,1",
    "srcvers=750.0",
    "vv=2",
  })
  local response = table.concat({
    u16be(0), u16be(0x8400), u16be(1), u16be(3), u16be(0), u16be(0),
    question,
    string.char(0xC0, 0x0C), u16be(12), u16be(1), u32be(120), u16be(#ptr_rdata), ptr_rdata,
    dns_name(instance), u16be(33), u16be(1), u32be(120), u16be(#srv_rdata), srv_rdata,
    dns_name(instance), u16be(16), u16be(1), u32be(120), u16be(#txt_rdata), txt_rdata,
  })

  local info = Driver.MDNS.parse_service_info(response, service)
  assert_eq(info.port, 7000, "airplay SRV port")
  assert_eq(info.txt.deviceid, "AA:BB:CC:DD:EE:FF", "airplay TXT deviceid")
  assert_eq(info.txt.model, "AppleTV14,1", "airplay TXT model")
  assert_eq(info.txt.srcvers, "750.0", "airplay TXT source version")
end

function tests.mdns_cached_port_falls_back_to_default()
  Driver.MDNS.invalidate("192.0.2.10")
  assert_eq(Driver.MDNS.has_cached_port("192.0.2.10"), false, "no cached companion port")
  assert_eq(Driver.MDNS.cached_port("192.0.2.10"), 49153, "default companion port")
  Driver.MDNS.last_port_by_host["192.0.2.10"] = 49222
  assert_eq(Driver.MDNS.has_cached_port("192.0.2.10"), true, "has cached companion port")
  assert_eq(Driver.MDNS.cached_port("192.0.2.10"), 49222, "cached companion port")
  Driver.MDNS.invalidate("192.0.2.10")
end

function tests.driver_version_comes_from_driver_xml()
  local old_c4 = C4
  C4 = { GetDriverConfigInfo = function(_, key) return key == "version" and "102" or "" end }
  local ok, err = pcall(function()
    assert_eq(Driver.version(), "102", "driver.xml version")
    assert_eq(Driver.CompanionClient.system_info_content({})._sv, "102", "system info version")
    C4 = { GetDriverConfigInfo = function() error("unavailable") end }
    assert_eq(Driver.version(), "unknown", "version fallback")
  end)
  C4 = old_c4
  assert(ok, err)
end

local function with_mdns_c4(fn)
  local old_c4 = C4
  C4 = {
    GetDriverConfigInfo = function() return "Apple TV Companion" end,
    GetDeviceID = function() return 0 end,
    GetBindingAddress = function() return "" end,
    CreateNetworkConnection = function() end,
    NetConnect = function() end,
    NetDisconnect = function() end,
    SetBindingAddress = function() end,
    SendToNetwork = function() end,
    SetTimer = function() return { Cancel = function() end } end,
  }
  Driver.MDNS.cancel_all()
  local ok, err = pcall(fn)
  Driver.MDNS.cancel_all()
  C4 = old_c4
  if not ok then error(err, 2) end
end

function tests.mdns_concurrent_discovery_queues_instead_of_dropping_callbacks()
  with_mdns_c4(function()
    local fired = {}
    Driver.MDNS.discover_companion_port("192.0.2.20", function(port)
      fired[#fired + 1] = "companion:" .. tostring(port)
    end)
    Driver.MDNS.discover_airplay_info("192.0.2.20", function(info)
      fired[#fired + 1] = "airplay:" .. tostring(info and info.port or "nil")
    end)
    assert_eq(#Driver.MDNS.queue, 1, "second discovery queued")
    assert_eq(#fired, 0, "no callback fired yet")

    Driver.MDNS.finish(nil, "timeout")
    assert_eq(fired[1], "companion:49153", "companion callback got the fallback port")
    assert_eq(Driver.MDNS.in_flight, true, "queued discovery started automatically")
    assert_eq(#Driver.MDNS.queue, 0, "queue drained")

    Driver.MDNS.finish(nil, "timeout")
    assert_eq(fired[2], "airplay:nil", "airplay callback still fired")
    assert_eq(#fired, 2, "both callbacks fired exactly once")
  end)
end

function tests.mdns_stalled_discovery_does_not_wedge_the_queue()
  with_mdns_c4(function()
    local fired = {}
    Driver.MDNS.discover_companion_port("192.0.2.21", function(port)
      fired[#fired + 1] = "first:" .. tostring(port)
    end)
    Driver.MDNS.started_at_ms = Driver.MDNS.now_ms() - (Driver.MDNS.TIMEOUT_MS * 10)

    Driver.MDNS.discover_airplay_info("192.0.2.21", function(info)
      fired[#fired + 1] = "second:" .. tostring(info and info.port or "nil")
    end)
    assert_eq(fired[1], "first:49153", "stalled discovery was completed, not orphaned")
    assert_eq(Driver.MDNS.in_flight, true, "new discovery took the slot")
    assert_eq(#Driver.MDNS.queue, 0, "new discovery did not have to queue")
  end)
end

function tests.mdns_queue_cap_answers_dropped_callers()
  with_mdns_c4(function()
    local answered = 0
    Driver.MDNS.discover_companion_port("192.0.2.22", function() answered = answered + 1 end)
    for _ = 1, Driver.MDNS.QUEUE_MAX + 2 do
      Driver.MDNS.discover_companion_port("192.0.2.22", function() answered = answered + 1 end)
    end
    assert_eq(#Driver.MDNS.queue, Driver.MDNS.QUEUE_MAX, "queue capped")
    assert_eq(answered, 2, "evicted callers were answered")
  end)
end

function tests.airplay_data_channel_dispatches_mrp_update_with_debug_off()
  local PB, BPlist = Driver.PB, Driver.BPlist
  local client = PB.field_string(2, "com.att.tv") .. PB.field_string(7, "DIRECTV")
  local path = PB.field_message(2, client)
  local now_playing = PB.field_string(2, "Channel 12") .. PB.field_string(9, "Live TV")
  local state = PB.field_message(1, now_playing) ..
    PB.field_varint(6, 2) ..
    PB.field_message(9, path)
  local message = PB.field_varint(1, 4) ..
    PB.field_string(2, "state-id") ..
    PB.field_varint(4, 0) ..
    PB.field_message(9, state)
  local payload = BPlist.encode({
    params = { data = BPlist.bytes(PB.varint(#message) .. message) },
  })

  local saved_handler = Driver.C4Driver.handle_airplay_mrp_update
  local saved_debug = DEBUGPRINT
  local seen

  local instance = setmetatable({
    send_post_device_info_bootstrap = function() end,
    send_reply = function() end,
  }, { __index = Driver.AirPlayDataChannelClient })

  Driver.C4Driver.handle_airplay_mrp_update = function(update) seen = update end

  local ok, err = pcall(function()
    for _, debug_on in ipairs({ false, true }) do
      seen = nil
      DEBUGPRINT = debug_on
      instance:handle_payload("event", 1, payload)
      local label = "debug=" .. tostring(debug_on)
      assert(seen ~= nil, "MRP update dispatched with " .. label)
      assert_eq(seen.app_bundle, "com.att.tv", "app bundle with " .. label)
      assert_eq(seen.app_name, "DIRECTV", "app name with " .. label)
      assert_eq(seen.title, "Live TV", "title with " .. label)
      assert_eq(seen.artist, "Channel 12", "artist with " .. label)
    end
  end)

  DEBUGPRINT = saved_debug
  Driver.C4Driver.handle_airplay_mrp_update = saved_handler
  if not ok then error(err, 2) end
end

function tests.airplay_monitor_retry_backs_off_exponentially()
  local AirPlay = Driver.AirPlay
  local saved_attempts = AirPlay.monitor_retry_attempts
  AirPlay.monitor_retry_attempts = 0

  local seen = {}
  for _ = 1, 8 do
    AirPlay.monitor_retry_attempts = AirPlay.monitor_retry_attempts + 1
    seen[#seen + 1] = Driver.C4Driver.airplay_monitor_retry_delay_ms()
  end

  assert_eq(seen[1], 15000, "first retry at the base delay")
  assert_eq(seen[2], 30000, "second retry doubles")
  assert_eq(seen[3], 60000, "third retry doubles again")
  assert_eq(seen[8], AirPlay.monitor_retry_max_ms, "retry delay is capped")
  assert_eq(seen[8] <= AirPlay.monitor_retry_max_ms, true, "never exceeds the cap")

  Driver.C4Driver.airplay_monitor_retry_succeeded()
  assert_eq(AirPlay.monitor_retry_attempts, 0, "success resets the backoff")

  AirPlay.monitor_retry_attempts = saved_attempts
end

function tests.airplay_monitor_backoff_survives_an_unstable_tunnel()
  local AirPlay = Driver.AirPlay
  local saved_attempts = AirPlay.monitor_retry_attempts
  AirPlay.monitor_retry_attempts = 3

  Driver.C4Driver.airplay_monitor_connected()
  assert_eq(AirPlay.monitor_retry_attempts, 3,
    "tunnel setup alone does not reset the backoff")
  assert_eq(Driver.C4Driver.airplay_monitor_retry_delay_ms(), 60000,
    "delay keeps growing across flapping sessions")

  Driver.C4Driver.airplay_monitor_retry_succeeded()
  assert_eq(AirPlay.monitor_retry_attempts, 0, "a stable session resets the backoff")

  AirPlay.monitor_retry_attempts = saved_attempts
end

function tests.connection_refused_logs_once_per_state_transition()
  local Log = Driver.Log
  local saved = { error = Log.error, debug = Log.debug, output = Log.output }
  local errors, debugs, outputs = {}, {}, {}
  Log.error = function(m) errors[#errors + 1] = tostring(m) end
  Log.debug = function(m) debugs[#debugs + 1] = tostring(m) end
  Log.output = function(m) outputs[#outputs + 1] = tostring(m) end

  local owner = {}
  local ok, err = pcall(function()
    for _ = 1, 25 do
      Driver.Refused.note_error(owner, "Companion", 111, "Connection refused")
    end
    Driver.Refused.note_connected(owner, "Companion")
  end)

  Log.error, Log.debug, Log.output = saved.error, saved.debug, saved.output
  assert_eq(ok, true, "refused logging did not raise: " .. tostring(err))
  assert_eq(#errors, 1, "25 refusals produce exactly one error line")
  assert_eq(#debugs, 24, "repeat refusals stay at debug")
  assert_eq(#outputs, 1, "recovery is reported once")
  assert(errors[1]:find("Connection refused", 1, true), "error line keeps the socket message")
  assert(outputs[1]:find("after 25 refused attempt", 1, true), "recovery reports the attempt count")
  assert_eq(owner.refused_attempts, 0, "recovery clears the refused counter")
end

function tests.non_refused_socket_errors_still_log_every_time()
  local Log = Driver.Log
  local saved = { error = Log.error, debug = Log.debug, output = Log.output }
  local errors, outputs = {}, {}
  Log.error = function(m) errors[#errors + 1] = tostring(m) end
  Log.debug = function() end
  Log.output = function(m) outputs[#outputs + 1] = tostring(m) end

  local owner = {}
  local ok = pcall(function()
    Driver.Refused.note_error(owner, "Companion", 113, "No route to host")
    Driver.Refused.note_error(owner, "Companion", 113, "No route to host")
    Driver.Refused.note_error(owner, "Companion", 111, "Connection refused")
    Driver.Refused.note_connected(owner, "Companion")
  end)

  Log.error, Log.debug, Log.output = saved.error, saved.debug, saved.output
  assert_eq(ok, true, "mixed socket errors did not raise")
  assert_eq(#errors, 3, "unrelated socket errors are never suppressed")
  assert_eq(#outputs, 1, "recovery still reported after the refused episode")
end

function tests.tlv8_roundtrip()
  local encoded = Driver.TLV8.encode({
    [0] = string.char(0x00),
    [6] = string.char(0x01),
  })
  local decoded = Driver.TLV8.decode(encoded)
  assert_eq(decoded[0], string.char(0x00), "tlv method")
  assert_eq(decoded[6], string.char(0x01), "tlv state")
end

function tests.companion_pair_setup_start_matches_pyatv_docs()
  local pair_setup = Driver.PairSetup.new({
    generate_ed25519_keypair = function()
      return {
        private_key = string.rep("\x01", 32),
        public_key = string.rep("\x02", 32),
      }
    end,
    random_bytes = function(n)
      return string.rep("\x03", n)
    end,
  })
  local frame = pair_setup:start()
  assert_eq(
    Driver.Bytes.hex(frame),
    "03000013e2435f706476000100060101455f7077547909",
    "pair setup M1 frame"
  )
end

function tests.pyatv_hap_credentials_roundtrip()
  local original = table.concat({
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    "4154562d4944",
    "434c49454e542d4944",
  }, ":")

  local credentials = Driver.Credentials.parse(original)
  assert_eq(credentials.type, "HAP", "credential type")
  assert_eq(Driver.Bytes.hex(credentials.ltpk), "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "ltpk")
  assert_eq(Driver.Bytes.hex(credentials.ltsk), "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f", "ltsk")
  assert_eq(Driver.Bytes.hex(credentials.atv_id), "4154562d4944", "atv id")
  assert_eq(Driver.Bytes.hex(credentials.client_id), "434c49454e542d4944", "client id")
  assert_eq(Driver.Credentials.stringify(credentials), original, "credential string")
end

function tests.hap_pairing_errors_include_stage_code_and_backoff()
  local payload = Driver.TLV8.encode_ordered({
    { 6, string.char(0x04) },
    { 7, string.char(0x03) },
    { 8, string.char(0x0a) },
  })
  local ok, err = pcall(Driver.PairVerify.decode_hap_response, payload, "AirPlay Pair-Setup M4")
  assert_eq(ok, false, "HAP error response rejected")
  assert(tostring(err):find("AirPlay Pair-Setup M4 error 3 (BackOff)", 1, true), "named HAP error")
  assert(tostring(err):find("state=M4", 1, true), "HAP error state")
  assert(tostring(err):find("backoff=10s", 1, true), "HAP error backoff")
end

function tests.companion_pairing_errors_include_stage_and_code()
  local payload = Driver.OPACK.encode(Driver.OPACK.dict({
    { "_pd", Driver.OPACK.bytes(Driver.TLV8.encode_ordered({
      { 6, string.char(0x04) },
      { 7, string.char(0x02) },
    })) },
  }))
  local ok, err = pcall(Driver.PairVerify.decode_pairing_data, payload, "Companion Pair-Setup M4")
  assert_eq(ok, false, "Companion HAP error response rejected")
  assert(tostring(err):find("Companion Pair-Setup M4 error 2 (Authentication)", 1, true),
    "named Companion HAP error")
end

function tests.pair_verify_frames_match_pyatv_source_vectors()
  local public_key = bytes_range(0, 31)
  assert_eq(
    Driver.Bytes.hex(Driver.PairVerify.encode_start(public_key)),
    "05000033e2435f706491250601010320000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f455f617554790c",
    "pair verify start"
  )

  local encrypted_data = bytes_range(0, 15)
  assert_eq(
    Driver.Bytes.hex(Driver.PairVerify.encode_next(encrypted_data)),
    "0600001be1435f7064850601030510000102030405060708090a0b0c0d0e0f",
    "pair verify next"
  )
end

function tests.pair_verify_flow_uses_injected_crypto()
  local public_key = bytes_range(0, 31)
  local server_public_key = bytes_range(32, 63)
  local encrypted_challenge = "challenge"
  local encrypted_response = "response"
  local shared_secret = "shared-secret"
  local credentials = Driver.Credentials.parse(table.concat({
    Driver.Bytes.hex(bytes_range(64, 95)),
    Driver.Bytes.hex(bytes_range(96, 127)),
    Driver.Bytes.hex("ATV-ID"),
    Driver.Bytes.hex("CLIENT-ID"),
  }, ":"))

  local fake_crypto = {
    generate_x25519_keypair = function()
      return {
        private_key = "private-key",
        public_key = public_key,
      }
    end,
    pair_verify_response = function(received_credentials, private_key, received_public_key, received_server_public_key, received_encrypted_data)
      assert_eq(received_credentials, credentials, "credentials")
      assert_eq(private_key, "private-key", "private key")
      assert_eq(received_public_key, public_key, "client public key")
      assert_eq(received_server_public_key, server_public_key, "server public key")
      assert_eq(received_encrypted_data, encrypted_challenge, "encrypted challenge")
      return encrypted_response, shared_secret
    end,
    hkdf_sha512 = function(salt, info, ikm)
      assert_eq(salt, "", "hkdf salt")
      assert_eq(ikm, shared_secret, "hkdf ikm")
      if info == "ClientEncrypt-main" then
        return "output-key"
      end
      if info == "ServerEncrypt-main" then
        return "input-key"
      end
      error("unexpected hkdf info: " .. tostring(info))
    end,
  }

  local verifier = Driver.PairVerify.new(credentials, fake_crypto)
  local start_frame = verifier:start()
  assert_eq(
    Driver.Bytes.hex(start_frame),
    "05000033e2435f706491250601010320000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f455f617554790c",
    "start frame"
  )

  local response_payload = Driver.OPACK.encode(Driver.OPACK.dict({
    { "_pd", Driver.OPACK.bytes(Driver.TLV8.encode_ordered({
      { 3, server_public_key },
      { 5, encrypted_challenge },
    })) },
  }))
  local next_frame, keys = verifier:finish(Driver.CompanionFrame.encode(Driver.CompanionFrame.PV_NEXT, response_payload))
  assert_eq(keys.output_key, "output-key", "output key")
  assert_eq(keys.input_key, "input-key", "input key")

  local decoded_next = Driver.CompanionFrame.try_decode(next_frame)
  local tlv = Driver.PairVerify.decode_pairing_data(decoded_next.payload)
  assert_eq(tlv[6], string.char(0x03), "next seq")
  assert_eq(tlv[5], encrypted_response, "encrypted response")
end

function tests.companion_session_encrypts_with_frame_header_aad()
  local encrypt_nonces = {}
  local decrypt_nonces = {}
  local fake_crypto = {
    encrypt = function(output_key, plaintext, aad, nonce)
      assert_eq(output_key, "output-key", "encrypt key")
      assert_eq(plaintext, "abc", "encrypt plaintext")
      assert_eq(Driver.Bytes.hex(aad), "08000013", "encrypt aad")
      encrypt_nonces[#encrypt_nonces + 1] = Driver.Bytes.hex(nonce)
      return plaintext .. string.rep("\0", 16)
    end,
    decrypt = function(input_key, ciphertext, aad, nonce)
      assert_eq(input_key, "input-key", "decrypt key")
      assert_eq(Driver.Bytes.hex(aad), "08000013", "decrypt aad")
      decrypt_nonces[#decrypt_nonces + 1] = Driver.Bytes.hex(nonce)
      return ciphertext:sub(1, #ciphertext - 16)
    end,
  }

  local session = Driver.CompanionSession.new("output-key", "input-key", fake_crypto)
  local frame = session:encode_frame(Driver.CompanionFrame.E_OPACK, "abc")
  assert_eq(Driver.Bytes.hex(frame), "08000013616263" .. string.rep("00", 16), "encrypted frame")

  local decoded, rest = session:try_decode(frame .. "tail")
  assert_eq(decoded.frame_type, Driver.CompanionFrame.E_OPACK, "decoded frame type")
  assert_eq(decoded.encrypted_length, 19, "decoded encrypted length")
  assert_eq(decoded.length, 3, "decoded plaintext length")
  assert_eq(decoded.payload, "abc", "decoded payload")
  assert_eq(rest, "tail", "decoded rest")
  assert_eq(encrypt_nonces[1], "000000000000000000000000", "first encrypt nonce")
  assert_eq(decrypt_nonces[1], "000000000000000000000000", "first decrypt nonce")
end

function tests.poly1305_matches_rfc7539_vector()
  local key = Driver.Bytes.from_hex(
    "85d6be7857556d337f4452fe42d506a8" ..
    "0103808afb0db2fd4abff6af4149f51b"
  )
  local msg = "Cryptographic Forum Research Group"
  assert_eq(
    Driver.Bytes.hex(Driver.ChaCha20Poly1305Pure.poly1305_mac(msg, key)),
    "a8061dc1305136c6c22b8baf0c0127a9",
    "RFC7539 Poly1305 MAC"
  )
end

function tests.poly1305_handles_varied_block_lengths()
  local key = Driver.Bytes.from_hex(
    "000102030405060708090a0b0c0d0e0f" ..
    "101112131415161718191a1b1c1d1e1f"
  )
  local vectors = {
    { len = 0, tag = "101112131415161718191a1b1c1d1e1f" },
    { len = 1, tag = "1f11131517191b1d1f21232527292b2d" },
    { len = 15, tag = "5305236ca07fc93d9ca416b23664fa50" },
    { len = 16, tag = "a2291a363def0b53845fa4126a6ad364" },
    { len = 17, tag = "f735c97f7308fd79222447fe76a96872" },
    { len = 31, tag = "7c57daa799d3d38243034a4af1f6ed2b" },
    { len = 32, tag = "e4a30dc29abba238e086b49b2916f440" },
    { len = 63, tag = "61abe275b6d2ccf0911fe932877a6643" },
    { len = 64, tag = "ec478e3080abb4e797340d66c9cbc65a" },
    { len = 65, tag = "ded264fe6bf02b57de5b3a7fc23e076a" },
  }

  for _, vector in ipairs(vectors) do
    local msg = bytes_range(0, vector.len - 1)
    assert_eq(
      Driver.Bytes.hex(Driver.ChaCha20Poly1305Pure.poly1305_mac(msg, key)),
      vector.tag,
      "Poly1305 len " .. tostring(vector.len)
    )
  end
end

function tests.x25519_matches_rfc7748_key_exchange_vectors()
  local alice_private = Driver.Bytes.from_hex(
    "77076d0a7318a57d3c16c17251b26645" ..
    "df4c2f87ebc0992ab177fba51db92c2a"
  )
  local bob_private = Driver.Bytes.from_hex(
    "5dab087e624a8a4b79e17f8b83800ee6" ..
    "6f3bb1292618b6fd1c2f8b27ff88e0ebef"
  )
  local alice_public = Driver.Bytes.from_hex(
    "8520f0098930a754748b7ddcb43ef75a" ..
    "0dbf3a0d26381af4eba4a98eaa9b4e6a"
  )
  local bob_public = Driver.Bytes.from_hex(
    "de9edb7d7b7dc1b4d35b61c2ece43537" ..
    "3f8343c85b78674dadfc7e146f882b4f"
  )
  local shared_secret = Driver.Bytes.from_hex(
    "4a5d9d5ba4ce2de1728e3bf480350f25" ..
    "e07e21c947d19e3376f09b3c1e161742"
  )

  assert_eq(Driver.X25519Pure.mul(alice_private, Driver.X25519Pure.BASE_POINT), alice_public, "alice public key")
  assert_eq(Driver.X25519Pure.mul(bob_private, Driver.X25519Pure.BASE_POINT), bob_public, "bob public key")
  assert_eq(Driver.X25519Pure.mul(alice_private, bob_public), shared_secret, "alice shared secret")
  assert_eq(Driver.X25519Pure.mul(bob_private, alice_public), shared_secret, "bob shared secret")
end

function tests.openssl_crypto_self_test_uses_documented_call_shapes()
  local fake = make_fake_openssl()

  with_fake_openssl(fake, function()
    with_crypto_self_test_sha512(function()
      assert_eq(Driver.OpenSSLCrypto.self_test(), true, "self test result")
    end)
  end)

  assert_contains(fake.calls, "rand.bytes:32", "secure random call")
end

function tests.openssl_crypto_hmac_supports_empty_key_without_c4_hmac()
  with_crypto_self_test_sha512(function()
    local digest = Driver.OpenSSLCrypto.hmac_sha512("key", "data")
    assert_eq(Driver.Bytes.hex(digest),
      "3c5953a18f7303ec653ba170ae334fafa08e3846f2efe317b87efce82376253c" ..
      "b52a8c31ddcde5a3a2eee183c2b34cb91f85e64ddbc325f7692b199473579c58",
      "hmac digest")

    local empty_key_digest = Driver.OpenSSLCrypto.hmac_sha512("", "data")
    assert_eq(Driver.Bytes.hex(empty_key_digest),
      "768c8b8791fd5a59d1cd1edb860054d746b181926b0551bcff4bd4e135f4bbc8" ..
      "9e395f9f250f8b582ebe92d3ff63dd401d3ab2af85790b24ecd92dce7466c16d",
      "empty-key hmac digest")
  end)
end

function tests.ed25519_matches_rfc8032_signature_vector()
  with_ed25519_vector_sha512(function()
    local public_key = Driver.Ed25519Pure.public_key_from_private(ED25519_VECTOR_SEED)
    assert_eq(public_key, ED25519_VECTOR_PUBLIC, "public key")
    local signature = Driver.Ed25519Pure.sign_expanded(
      Driver.Ed25519Pure.expand_private_key(ED25519_VECTOR_SEED, public_key), "")
    assert_eq(signature, ED25519_VECTOR_SIGNATURE, "signature")
    assert_eq(Driver.Ed25519Pure.verify(public_key, signature, ""), true, "verify")
  end)
end

function tests.openssl_crypto_pair_verify_response_uses_pure_x25519_and_ed25519_hooks()
  local private_key = Driver.Bytes.from_hex(
    "77076d0a7318a57d3c16c17251b26645" ..
    "df4c2f87ebc0992ab177fba51db92c2a"
  )
  local public_key = Driver.Bytes.from_hex(
    "8520f0098930a754748b7ddcb43ef75a" ..
    "0dbf3a0d26381af4eba4a98eaa9b4e6a"
  )
  local server_public_key = Driver.Bytes.from_hex(
    "de9edb7d7b7dc1b4d35b61c2ece43537" ..
    "3f8343c85b78674dadfc7e146f882b4f"
  )
  local expected_shared_secret = Driver.Bytes.from_hex(
    "4a5d9d5ba4ce2de1728e3bf480350f25" ..
    "e07e21c947d19e3376f09b3c1e161742"
  )
  local credentials = Driver.Credentials.parse(table.concat({
    Driver.Bytes.hex(bytes_range(64, 95)),
    Driver.Bytes.hex(bytes_range(96, 127)),
    Driver.Bytes.hex("ATV-ID"),
    Driver.Bytes.hex("CLIENT-ID"),
  }, ":"))
  local server_signature = "server-signature"
  local decrypted_challenge = Driver.TLV8.encode_ordered({
    { 1, credentials.atv_id },
    { 10, server_signature },
  })
  local fake = make_fake_openssl({
    decrypt_plaintext = decrypted_challenge,
  })

  local old_verify = Driver.OpenSSLCrypto._verify_ed25519
  local old_sign = Driver.OpenSSLCrypto._sign_ed25519
  local old_decrypt = Driver.OpenSSLCrypto._chacha20_poly1305_decrypt
  local old_encrypt = Driver.OpenSSLCrypto._chacha20_poly1305_encrypt
  local old_hkdf = Driver.OpenSSLCrypto.hkdf_sha512
  Driver.OpenSSLCrypto._verify_ed25519 = function(received_public_key, received_signature, received_data)
    assert_eq(received_public_key, credentials.ltpk, "verify public key")
    assert_eq(received_signature, server_signature, "verify signature")
    assert_eq(received_data, server_public_key .. credentials.atv_id .. public_key, "verify data")
    return true
  end
  Driver.OpenSSLCrypto._sign_ed25519 = function(received_private_key, received_data)
    assert_eq(received_private_key, credentials.ltsk, "sign private key")
    assert_eq(received_data, public_key .. credentials.client_id .. server_public_key, "sign data")
    return "controller-signature"
  end
  Driver.OpenSSLCrypto._chacha20_poly1305_decrypt = function()
    return decrypted_challenge
  end
  Driver.OpenSSLCrypto._chacha20_poly1305_encrypt = function()
    return "ciphertext" .. string.rep("T", 16)
  end
  Driver.OpenSSLCrypto.hkdf_sha512 = function(salt, info, ikm)
    assert_eq(salt, "Pair-Verify-Encrypt-Salt", "pair-verify hkdf salt")
    assert_eq(info, "Pair-Verify-Encrypt-Info", "pair-verify hkdf info")
    assert_eq(ikm, expected_shared_secret, "pair-verify hkdf ikm")
    return "session-key"
  end

  with_fake_openssl(fake, function()
    local encrypted_response, shared_secret = Driver.OpenSSLCrypto.pair_verify_response(
      credentials,
      private_key,
      public_key,
      server_public_key,
      "ciphertext" .. string.rep("T", 16)
    )

    assert_eq(shared_secret, expected_shared_secret, "shared secret")
    assert_eq(encrypted_response, "ciphertext" .. string.rep("T", 16), "encrypted response")
  end)
  Driver.OpenSSLCrypto._verify_ed25519 = old_verify
  Driver.OpenSSLCrypto._sign_ed25519 = old_sign
  Driver.OpenSSLCrypto._chacha20_poly1305_decrypt = old_decrypt
  Driver.OpenSSLCrypto._chacha20_poly1305_encrypt = old_encrypt
  Driver.OpenSSLCrypto.hkdf_sha512 = old_hkdf
end

function tests.companion_client_pair_verify_enables_encrypted_session()
  local public_key = bytes_range(0, 31)
  local server_public_key = bytes_range(32, 63)
  local encrypted_challenge = "challenge"
  local encrypted_response = "response"
  local credentials = Driver.Credentials.parse(table.concat({
    Driver.Bytes.hex(bytes_range(64, 95)),
    Driver.Bytes.hex(bytes_range(96, 127)),
    Driver.Bytes.hex("ATV-ID"),
    Driver.Bytes.hex("CLIENT-ID"),
  }, ":"))
  local writes = {}
  local states = {}
  local transport = {
    Write = function(_, data)
      writes[#writes + 1] = data
    end,
  }
  local fake_crypto = {
    generate_x25519_keypair = function()
      return {
        private_key = "private-key",
        public_key = public_key,
      }
    end,
    pair_verify_response = function()
      return encrypted_response, "shared-secret"
    end,
    hkdf_sha512 = function(_, info)
      if info == "ClientEncrypt-main" then
        return "output-key"
      end
      if info == "ServerEncrypt-main" then
        return "input-key"
      end
      error("unexpected hkdf info")
    end,
    encrypt = function(_, plaintext)
      return plaintext .. string.rep("\0", 16)
    end,
    decrypt = function(_, ciphertext)
      return ciphertext:sub(1, #ciphertext - 16)
    end,
    random_bytes = function(n)
      assert_eq(n, 4, "session sid random length")
      return "\x78\x56\x34\x12"
    end,
  }

  local client = Driver.CompanionClient.new({
    credentials = credentials,
    crypto = fake_crypto,
    transport = transport,
    on_state = function(state)
      states[#states + 1] = state
    end,
  })

  client:connect("127.0.0.1", 49153)
  assert_eq(states[1], "CONNECTED", "connected state")
  assert_eq(states[2], "PAIR_VERIFY_STARTED", "pair verify state")
  assert_eq(
    Driver.Bytes.hex(writes[1]),
    "05000033e2435f706491250601010320000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f455f617554790c",
    "pair verify start write"
  )

  local response_payload = Driver.OPACK.encode(Driver.OPACK.dict({
    { "_pd", Driver.OPACK.bytes(Driver.TLV8.encode_ordered({
      { 3, server_public_key },
      { 5, encrypted_challenge },
    })) },
  }))
  client:receive(Driver.CompanionFrame.encode(Driver.CompanionFrame.PV_NEXT, response_payload))

  assert_eq(states[3], "PAIR_VERIFY_M3_SENT", "pair verify m3 state")
  assert_eq(client.session, nil, "session not enabled before pair-verify ack")
  assert_eq(writes[3], nil, "session start not sent before pair-verify ack")

  local ack_payload = Driver.OPACK.encode(Driver.OPACK.dict({
    { "_pd", Driver.OPACK.bytes(Driver.TLV8.encode_ordered({ { 6, string.char(0x04) } })) },
  }))
  client:receive(Driver.CompanionFrame.encode(Driver.CompanionFrame.PV_NEXT, ack_payload))

  assert_eq(states[4], "READY", "ready state")
  assert(client.session ~= nil, "session enabled")
  assert_eq(Driver.Companion.client, nil, "standalone client does not set global client")

  local second = Driver.CompanionFrame.try_decode(writes[2])
  local tlv = Driver.PairVerify.decode_pairing_data(second.payload)
  assert_eq(tlv[6], string.char(0x03), "pair verify next seq")
  assert_eq(tlv[5], encrypted_response, "pair verify next encrypted")

  local decoded_system_info = client.session:try_decode(writes[3])
  local system_info_msg = Driver.OPACK.decode(decoded_system_info.payload)
  assert_table_has(system_info_msg, "_i", "_systemInfo")
  client:start_companion_services()
  assert_eq(writes[4], nil, "startup sequence does not re-enter while system info is pending")

  client:receive(client.session:encode_frame(Driver.CompanionFrame.E_OPACK, Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({}) },
    { "_x", system_info_msg._x },
  }))))

  local decoded_touch_start = client.session:try_decode(writes[4])
  local touch_start_msg = Driver.OPACK.decode(decoded_touch_start.payload)
  assert_table_has(touch_start_msg, "_i", "_touchStart")

  client:receive(client.session:encode_frame(Driver.CompanionFrame.E_OPACK, Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({}) },
    { "_x", touch_start_msg._x },
  }))))

  local decoded_start_frame = client.session:try_decode(writes[5])
  local start_msg = Driver.OPACK.decode(decoded_start_frame.payload)
  assert_table_has(start_msg, "_i", "_sessionStart")
  assert_table_has(start_msg._c, "_srvT", "com.apple.tvremoteservices")
  assert_eq(start_msg._c._sid, client.session_local_sid, "session start sid matches local sid")
  assert_eq(states[5], "SESSION_STARTING", "session starting state")
  assert_eq(client.session_local_sid, 0x12345678, "local sid from crypto random")

  client:receive(client.session:encode_frame(Driver.CompanionFrame.E_OPACK, Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({ { "_sid", 0x87654321 } }) },
    { "_x", start_msg._x },
  }))))
  local tv_rc_frame = client.session:try_decode(writes[6])
  local tv_rc_msg = Driver.OPACK.decode(tv_rc_frame.payload)
  assert_table_has(tv_rc_msg, "_i", "TVRCSessionStart")
  assert_table_has(tv_rc_msg._c, "ProtocolVersionKey", "1.2")

  client:receive(client.session:encode_frame(Driver.CompanionFrame.E_OPACK, Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({}) },
    { "_x", tv_rc_msg._x },
  }))))

  local ti_start_frame = client.session:try_decode(writes[7])
  local ti_start_msg = Driver.OPACK.decode(ti_start_frame.payload)
  assert_table_has(ti_start_msg, "_i", "_tiStart")

  client:receive(client.session:encode_frame(Driver.CompanionFrame.E_OPACK, Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({}) },
    { "_x", ti_start_msg._x },
  }))))

  local launch_request, launch_frame = client:send_or_queue_opack(
    "_launchApp", { _bundleID = "com.netflix.Netflix" }, 2)
  assert_table_has(launch_request, "_i", "_launchApp")
  assert_eq(launch_frame:byte(1), Driver.CompanionFrame.E_OPACK, "encrypted launch frame type")
  assert_eq(#launch_frame, #Driver.Companion.encode_request_payload(launch_request) + 20, "encrypted launch frame length")
  local decoded_launch = client.session:try_decode(launch_frame)
  local decoded_request = Driver.OPACK.decode(decoded_launch.payload)
  assert_table_has(decoded_request, "_i", "_launchApp")
  assert_table_has(decoded_request._c, "_bundleID", "com.netflix.Netflix")
end

function tests.driver_imports_and_resets_companion_credentials()
  local old_properties = Properties
  Properties = { ["Launch App"] = "", ["Current App"] = "", ["Pairing PIN"] = "1234" }
  Driver._test_storage = {}

  local credentials = table.concat({
    Driver.Bytes.hex(bytes_range(0, 31)),
    Driver.Bytes.hex(bytes_range(32, 63)),
    Driver.Bytes.hex("ATV-ID"),
    Driver.Bytes.hex("CLIENT-ID"),
  }, ":")

  Driver.C4Driver.import_credentials(credentials)
  assert_eq(Driver._test_storage.companion_credentials, credentials, "stored credentials")
  assert_eq(Properties["Connection State"], "Credentials Imported", "import state")
  assert_eq(Driver.Companion.credentials.type, "HAP", "companion credentials")

  Driver.C4Driver.reset_pairing()
  assert_eq(Driver._test_storage.companion_credentials, nil, "reset credentials")
  assert_eq(Driver._test_storage.airplay_credentials, nil, "reset airplay credentials")
  assert_eq(Driver.Companion.credentials, nil, "reset companion credentials")
  assert_eq(Driver.AirPlay.credentials, nil, "reset airplay credentials table")
  assert_eq(Properties["Connection State"], "Disconnected", "reset state")

  Properties = old_properties
end

function tests.driver_imports_and_loads_airplay_credentials()
  local old_properties = Properties
  Properties = { ["Connection State"] = "" }
  Driver._test_storage = {}
  Driver.state = Driver._test_storage

  local credentials = table.concat({
    Driver.Bytes.hex(bytes_range(0, 31)),
    Driver.Bytes.hex(bytes_range(32, 63)),
    Driver.Bytes.hex("AIRPLAY-ID"),
    Driver.Bytes.hex("AIRPLAY-CLIENT"),
  }, ":")

  Driver.C4Driver.import_airplay_credentials(credentials)
  assert_eq(Driver._test_storage.airplay_credentials, credentials, "stored airplay credentials")
  assert_eq(Properties["Connection State"], "AirPlay Credentials Imported", "airplay import state")
  assert_eq(Driver.AirPlay.credentials.type, "HAP", "airplay credential type")

  Driver.AirPlay.credentials = nil
  Driver.C4Driver.load_persisted_airplay_credentials()
  assert_eq(Driver.Bytes.hex(Driver.AirPlay.credentials.client_id), Driver.Bytes.hex("AIRPLAY-CLIENT"), "loaded airplay client id")

  Properties = old_properties
end

function tests.airplay_credentials_opc_reimports_after_reset_clears_storage()
  local old_properties = Properties
  Properties = { ["Connection State"] = "", ["AirPlay Credentials"] = "" }
  Driver._test_storage = {}
  Driver.state = Driver._test_storage

  local credentials = table.concat({
    Driver.Bytes.hex(bytes_range(0, 31)),
    Driver.Bytes.hex(bytes_range(32, 63)),
    Driver.Bytes.hex("AIRPLAY-ID"),
    Driver.Bytes.hex("AIRPLAY-CLIENT"),
  }, ":")

  OPC.AirPlay_Credentials(credentials)
  assert_eq(Driver._test_storage.airplay_credentials, credentials, "initial import stored")

  Driver.state.airplay_credentials = nil
  Driver.AirPlay.credentials = nil
  OPC.AirPlay_Credentials(credentials)
  assert_eq(Driver._test_storage.airplay_credentials, credentials, "re-import stored after reset")
  assert_eq(Driver.AirPlay.credentials.type, "HAP", "re-import parsed credentials")

  Properties = old_properties
end

function tests.hap_session_encrypts_with_length_aad_and_padded_counter_nonce()
  local calls = {}
  local fake_crypto = {
    encrypt = function(key, plaintext, aad, nonce)
      calls[#calls + 1] = {
        op = "encrypt",
        key = key,
        plaintext = plaintext,
        aad = aad,
        nonce = nonce,
      }
      return plaintext .. string.rep("T", 16)
    end,
    decrypt = function(key, ciphertext, aad, nonce)
      calls[#calls + 1] = {
        op = "decrypt",
        key = key,
        ciphertext = ciphertext,
        aad = aad,
        nonce = nonce,
      }
      return ciphertext:sub(1, #ciphertext - 16)
    end,
  }

  local session = Driver.HAPSession.new("write-key", "read-key", fake_crypto)
  local encrypted = session:encrypt("hello")
  assert_eq(encrypted:sub(1, 2), Driver.Bytes.uint_le(5, 2), "HAP frame length")
  assert_eq(calls[1].key, "write-key", "HAP encrypt key")
  assert_eq(calls[1].aad, Driver.Bytes.uint_le(5, 2), "HAP length aad")
  assert_eq(Driver.Bytes.hex(calls[1].nonce), "000000000000000000000000", "HAP first nonce")

  local plaintext = session:decrypt(Driver.Bytes.uint_le(5, 2) .. "world" .. string.rep("T", 16))
  assert_eq(plaintext, "world", "HAP decrypted plaintext")
  assert_eq(calls[2].key, "read-key", "HAP decrypt key")
  assert_eq(calls[2].aad, Driver.Bytes.uint_le(5, 2), "HAP decrypt aad")
  assert_eq(Driver.Bytes.hex(calls[2].nonce), "000000000000000000000000", "HAP first decrypt nonce")
end

function tests.hap_session_encrypted_buffer_is_bounded()
  local old_max = Driver.HAPSession.MAX_ENCRYPTED_BUFFER_BYTES
  Driver.HAPSession.MAX_ENCRYPTED_BUFFER_BYTES = 4
  local session = Driver.HAPSession.new("write-key", "read-key", {
    decrypt = function() return "" end,
  })

  local ok, err = pcall(function()
    session:decrypt(string.rep("x", 5))
  end)

  Driver.HAPSession.MAX_ENCRYPTED_BUFFER_BYTES = old_max
  assert_eq(ok, false, "oversized HAP encrypted buffer rejected")
  assert(tostring(err):find("HAP encrypted buffer", 1, true), "HAP buffer error labels source")
  assert_eq(session.encrypted_buffer, "", "oversized HAP encrypted buffer cleared")
end

function tests.airplay_control_client_pair_verifies_then_gets_encrypted_info()
  local credentials = Driver.Credentials.parse(table.concat({
    Driver.Bytes.hex(bytes_range(0, 31)),
    Driver.Bytes.hex(bytes_range(32, 63)),
    Driver.Bytes.hex("ATV-ID"),
    Driver.Bytes.hex("CLIENT-ID"),
  }, ":"))
  local fake_crypto = {
    generate_x25519_keypair = function()
      return { private_key = "private-key", public_key = bytes_range(64, 95) }
    end,
    pair_verify_response = function(_, _, _, _, _)
      return "encrypted-response", "shared-secret"
    end,
    hkdf_sha512 = function(_, info, _)
      if info == "Control-Write-Encryption-Key" then return "write-key" end
      if info == "Control-Read-Encryption-Key" then return "read-key" end
      error("unexpected hkdf info")
    end,
    encrypt = function(_, plaintext)
      return plaintext .. string.rep("T", 16)
    end,
    decrypt = function(_, ciphertext)
      return ciphertext:sub(1, #ciphertext - 16)
    end,
  }
  local writes = {}
  local transport = {
    Write = function(_, data)
      writes[#writes + 1] = data
      return true
    end,
  }
  local received_info
  local client = Driver.AirPlayControlClient.new({
    host = "192.0.2.55",
    port = 7000,
    credentials = credentials,
    crypto = fake_crypto,
    transport = transport,
    on_info = function(response)
      received_info = response
    end,
  })

  local function http_response(body, content_type)
    return table.concat({
      "HTTP/1.1 200 OK",
      "Content-Type: " .. (content_type or "application/octet-stream"),
      "Content-Length: " .. tostring(#(body or "")),
      "",
      "",
    }, "\r\n") .. (body or "")
  end

  client:connect()
  assert(writes[1]:find("POST /pair%-verify HTTP/1.1"), "pair verify m1 request")
  client:receive(http_response(Driver.TLV8.encode_ordered({
    { 3, bytes_range(96, 127) },
    { 5, "encrypted-challenge" },
  })))
  assert(writes[2]:find("POST /pair%-verify HTTP/1.1"), "pair verify m3 request")
  client:receive(http_response(Driver.TLV8.encode_ordered({ { 6, string.char(0x04) } })))
  assert_eq(client.state, "ENCRYPTED_INFO", "encrypted info state")
  assert_eq(writes[3]:sub(1, 2), Driver.Bytes.uint_le(#"GET /info HTTP/1.1\r\nHost: 192.0.2.55:7000\r\nUser-Agent: AirPlay/550.10\r\nConnection: keep-alive\r\nAccept: application/x-apple-binary-plist\r\n\r\n", 2), "encrypted GET length")

  local encrypted_response = http_response("bplist-body", "application/x-apple-binary-plist")
  client:receive(Driver.Bytes.uint_le(#encrypted_response, 2) .. encrypted_response .. string.rep("T", 16))
  assert(received_info ~= nil, "encrypted info callback")
  assert_eq(received_info.status, 200, "encrypted info status")
  assert_eq(received_info.body, "bplist-body", "encrypted info body")
end

function tests.bplist_roundtrips_nested_setup_payloads()
  local payload = {
    isRemoteControlOnly = true,
    eventPort = 12345,
    streams = {
      {
        dataPort = 54321,
        wantsDedicatedSocket = true,
        clientTypeUUID = "1910A70F-DBC0-4242-AF95-115DB30604E1",
      },
    },
  }
  local decoded = Driver.BPlist.decode(Driver.BPlist.encode(payload))
  assert_eq(decoded.isRemoteControlOnly, true, "bplist bool")
  assert_eq(decoded.eventPort, 12345, "bplist int")
  assert_eq(decoded.streams[1].dataPort, 54321, "bplist nested int")
  assert_eq(decoded.streams[1].clientTypeUUID, "1910A70F-DBC0-4242-AF95-115DB30604E1", "bplist nested string")
end

function tests.airplay_control_client_runs_rtsp_tunnel_setup_probe()
  local old_c4 = C4
  local credentials = Driver.Credentials.parse(table.concat({
    Driver.Bytes.hex(bytes_range(0, 31)),
    Driver.Bytes.hex(bytes_range(32, 63)),
    Driver.Bytes.hex("ATV-ID"),
    Driver.Bytes.hex("CLIENT-ID"),
  }, ":"))
  local random_values = {
    string.rep("\1", 4),
    string.rep("\2", 8),
    string.rep("\3", 16),
    string.rep("\4", 16),
    string.rep("\5", 4),
    string.rep("\6", 16),
    string.rep("\7", 16),
  }
  local fake_crypto = {
    generate_x25519_keypair = function()
      return { private_key = "private-key", public_key = bytes_range(64, 95) }
    end,
    pair_verify_response = function(_, _, _, _, _)
      return "encrypted-response", "shared-secret"
    end,
    hkdf_sha512 = function(_, info, _)
      if info == "Control-Write-Encryption-Key" then return "write-key" end
      if info == "Control-Read-Encryption-Key" then return "read-key" end
      if info == "Events-Read-Encryption-Key" then return "event-write-key" end
      if info == "Events-Write-Encryption-Key" then return "event-read-key" end
      if info == "DataStream-Output-Encryption-Key" then return "data-write-key" end
      if info == "DataStream-Input-Encryption-Key" then return "data-read-key" end
      error("unexpected hkdf info")
    end,
    random_bytes = function(n)
      local value = table.remove(random_values, 1) or string.rep("\8", n)
      return value:sub(1, n)
    end,
    encrypt = function(_, plaintext)
      return plaintext .. string.rep("T", 16)
    end,
    decrypt = function(_, ciphertext)
      return ciphertext:sub(1, #ciphertext - 16)
    end,
  }
  local writes = {}
  local event_writes = {}
  local channel_close_calls = 0
  local transport = {
    Write = function(_, data)
      writes[#writes + 1] = data
      return true
    end,
  }
  C4 = {
    CreateTCPClient = function()
      local callbacks = {}
      local tcp = {
        OnConnect = function(self, cb) callbacks.connect = cb; return self end,
        OnRead = function(self, cb) callbacks.read = cb; return self end,
        OnDisconnect = function(self, cb) callbacks.disconnect = cb; return self end,
        OnError = function(self, cb) callbacks.error = cb; return self end,
        Connect = function(self)
          callbacks.connect(self)
          return self
        end,
        ReadUpTo = function() return true end,
        Write = function(_, data)
          event_writes[#event_writes + 1] = data
          return true
        end,
        Close = function()
          channel_close_calls = channel_close_calls + 1
        end,
      }
      return tcp
    end,
  }
  local tunnel_result
  local client = Driver.AirPlayControlClient.new({
    host = "192.0.2.55",
    port = 7000,
    credentials = credentials,
    crypto = fake_crypto,
    transport = transport,
    probe = "tunnel_setup",
    on_tunnel_setup = function(result)
      tunnel_result = result
    end,
  })

  local function http_response(body, protocol)
    return table.concat({
      (protocol or "HTTP/1.1") .. " 200 OK",
      "Content-Type: application/x-apple-binary-plist",
      "Content-Length: " .. tostring(#(body or "")),
      "",
      "",
    }, "\r\n") .. (body or "")
  end

  local function hap_frame(plaintext)
    return Driver.Bytes.uint_le(#plaintext, 2) .. plaintext .. string.rep("T", 16)
  end

  client:connect()
  client:receive(http_response(Driver.TLV8.encode_ordered({
    { 3, bytes_range(96, 127) },
    { 5, "encrypted-challenge" },
  })))
  client:receive(http_response(Driver.TLV8.encode_ordered({ { 6, string.char(0x04) } })))
  assert_eq(client.state, "RTSP_EVENT_SETUP", "event setup state")
  assert(writes[3]:find("SETUP rtsp://192%.0%.2%.55/"), "encrypted event setup request")

  client:receive(hap_frame(http_response(Driver.BPlist.encode({ eventPort = 49152 }), "RTSP/1.0")))
  assert_eq(client.state, "RTSP_RECORD", "record state")
  assert(client.event_channel ~= nil, "event channel created")
  assert_eq(#event_writes, 0, "event channel does not send on connect")
  client:receive(hap_frame(http_response("", "RTSP/1.0")))
  assert_eq(client.state, "RTSP_DATA_SETUP", "data setup state")
  client:receive(hap_frame(http_response(Driver.BPlist.encode({
    streams = {
      { dataPort = 49153 },
    },
  }), "RTSP/1.0")))

  assert_eq(client.state, "DATA_CHANNEL_ACTIVE", "data channel active state")
  assert(tunnel_result ~= nil, "tunnel callback")
  assert_eq(tunnel_result.event_port, 49152, "event port")
  assert_eq(tunnel_result.data_port, 49153, "data port")
  assert(client.data_channel ~= nil, "data channel created")
  assert_eq(#event_writes, 1, "data channel sends initial device info only")
  client.data_channel:receive(hap_frame(Driver.Bytes.uint_be(1, 4) .. string.rep("\0", 28)))
  assert_eq(channel_close_calls, 1, "invalid data frame closes data channel")
  assert_eq(client.data_channel.buffer, "", "invalid data frame clears buffer")
  C4 = old_c4
end

function tests.execute_command_routes_driver_commands()
  local old_properties = Properties
  Properties = { ["Launch App"] = "", ["Current App"] = "" }
  Driver.Companion.sent_messages = {}
  ExecuteCommand("LAUNCH_APP", { BUNDLE_ID_OR_URL = "com.netflix.Netflix" })
  local launch = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(launch, "_i", "_launchApp")
  assert_table_has(launch._c, "_bundleID", "com.netflix.Netflix")
  assert_eq(Properties["Current App"], "", "current app not set until confirmation")

  ExecuteCommand("Launch App", { ["Bundle ID or URL"] = "https://www.netflix.com/title/80234304" })
  launch = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(launch, "_i", "_launchApp")
  assert_table_has(launch._c, "_urlS", "https://www.netflix.com/title/80234304")

  ExecuteCommand("REFRESH_APP_LIST", {})
  local refresh = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(refresh, "_i", "FetchLaunchableApplicationsEvent")
  Properties = old_properties
end

function tests.programming_remote_buttons_send_hid_commands()
  local cases = {
    { command = "Home", hid = 7 },
    { command = "Menu", hid = 5 },
    { command = "Guide", hid = 17 },
    { command = "Select", hid = 6 },
    { command = "Play/Pause", hid = 14 },
    { command = "Channel Up", hid = 15 },
    { command = "Channel Down", hid = 16 },
    { command = "Volume Up", hid = 8 },
    { command = "Volume Down", hid = 9 },
    { command = "Page Up", hid = 18 },
    { command = "Page Down", hid = 19 },
    { command = "Sleep", hid = 12 },
    { command = "Wake", hid = 13 },
  }

  for _, case in ipairs(cases) do
    Driver.Companion.sent_messages = {}
    ExecuteCommand(case.command, {})
    assert_eq(#Driver.Companion.sent_messages, 2, case.command .. " sends a tap")
    assert_eq(Driver.Companion.sent_messages[1]._c._hidC, case.hid, case.command .. " press hid")
    assert_eq(Driver.Companion.sent_messages[1]._c._hBtS, 1, case.command .. " press state")
    assert_eq(Driver.Companion.sent_messages[2]._c._hBtS, 2, case.command .. " release state")
  end

  Driver.Companion.sent_messages = {}
  ExecuteCommand("CHANNEL_UP", {})
  assert_eq(Driver.Companion.sent_messages[1]._c._hidC, 15, "underscore alias resolves")

  Driver.Companion.sent_messages = {}
  ExecuteCommand("App Switcher", {})
  assert_eq(#Driver.Companion.sent_messages, 4, "app switcher double taps home")
  assert_eq(Driver.Companion.sent_messages[4]._c._hidC, 7, "app switcher home hid")
end

function tests.programming_control_center_holds_home()
  local old_c4 = C4
  local old_set_timer = SetTimer
  local timers = {}
  C4 = { KillTimer = function() end }
  SetTimer = function(name, interval, callback)
    timers[#timers + 1] = { name = name, interval = interval, callback = callback }
    return name
  end

  Driver.Companion.sent_messages = {}
  ExecuteCommand("Control Center", {})
  assert_eq(#Driver.Companion.sent_messages, 1, "hold presses without releasing")
  assert_eq(Driver.Companion.sent_messages[1]._c._hidC, 7, "hold home hid")
  assert_eq(Driver.Companion.sent_messages[1]._c._hBtS, 1, "hold press state")
  assert_eq(#timers, 1, "hold arms a release timer")
  assert_eq(timers[1].interval, Driver.Companion.hold_ms, "hold uses the configured duration")

  timers[1].callback()
  assert_eq(#Driver.Companion.sent_messages, 2, "hold releases on timer")
  assert_eq(Driver.Companion.sent_messages[2]._c._hBtS, 2, "hold release state")

  C4 = old_c4
  SetTimer = old_set_timer
end

function tests.programming_launch_app_resolves_property_style_selection()
  local old_properties = Properties
  Properties = { ["Launch App"] = "", ["Current App"] = "" }
  Driver.Companion.app_list = {
    ["com.netflix.Netflix"] = "Netflix",
    ["com.google.ios.youtube"] = "YouTube",
  }
  local _, rows = Driver.Companion.parse_app_list(Driver.Companion.app_list)
  Driver.Companion.app_list_rows = rows
  Driver.Companion.sent_messages = {}

  ExecuteCommand("Launch_App", { ["Bundle ID or URL"] = "Netflix | com.netflix.Netflix" })
  local launch = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_eq(launch._i, "_launchApp", "programming launch uses resolved selection")
  assert_eq(launch._c._bundleID, "com.netflix.Netflix", "programming launch bundle")

  Driver.Companion.sent_messages = {}
  ExecuteCommand("LAUNCH_APP", { ["Bundle ID or URL"] = "YouTube" })
  launch = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_eq(launch._c._bundleID, "com.google.ios.youtube", "programming launch resolves app name")

  Driver.Companion.sent_messages = {}
  ExecuteCommand("Launch App By ID", { ["Bundle ID or URL"] = "com.netflix.Netflix" })
  launch = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_eq(launch._c._bundleID, "com.netflix.Netflix", "free-type launch by id")

  Properties = old_properties
end

function tests.get_command_param_list_returns_launch_app_selector_items()
  Driver.Companion.app_list = {
    ["com.netflix.Netflix"] = "Netflix",
    ["com.google.ios.youtube"] = "YouTube",
  }
  local _, rows = Driver.Companion.parse_app_list(Driver.Companion.app_list)
  Driver.Companion.app_list_rows = rows

  local items = GetCommandParamList("Launch App", "Bundle ID or URL")
  assert(type(items) == "table", "returns a table")
  assert_eq(items[1], "", "leading blank entry")
  local joined = table.concat(items, "\n")
  assert(joined:match("Netflix | com%.netflix%.Netflix"), "includes Netflix row")
  assert(joined:match("YouTube | com%.google%.ios%.youtube"), "includes YouTube row")

  assert_eq(GetCommandParamList("Launch App", "Other"), nil, "unknown param ignored")
end

function tests.get_command_param_list_hints_when_no_apps()
  Driver.Companion.app_list = {}
  Driver.Companion.app_list_rows = {}

  local items = GetCommandParamList("Launch App", "Bundle ID or URL")
  assert(type(items) == "table", "returns a table")
  assert_eq(items[1], "", "leading blank entry")
  local joined = table.concat(items, "\n")
  assert(joined:match("Refresh App List"), "hints toward Refresh App List when empty")

  Driver.Companion.app_list_rows = nil
  local items_nil = GetCommandParamList("Launch App", "Bundle ID or URL")
  assert(type(items_nil) == "table" and items_nil[2] ~= nil, "handles nil rows with hint")
end

function tests.refresh_app_list_uses_existing_client()
  local old_properties = Properties
  Properties = { ["Current App"] = "" }
  local writes = {}
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    crypto = {
      encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
      decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
    },
    transport = { Write = function(_, data) writes[#writes + 1] = data end },
  })
  client.session = Driver.CompanionSession.new("out", "in", client.crypto)
  client.state = "SESSION_ACTIVE"
  Driver.Companion.client = client
  Driver.Companion.credentials = client.credentials

  Driver.C4Driver.refresh_app_list()
  assert_eq(#writes, 1, "refresh app list writes to active client")
  local decoded = client.session:try_decode(writes[1])
  local message = Driver.OPACK.decode(decoded.payload)
  assert_eq(message._i, "FetchLaunchableApplicationsEvent", "refresh app list command")

  Driver.Companion.client = nil
  Driver.Companion.credentials = nil
  Properties = old_properties
end

local function menu_tap_env()
  local writes = {}
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    crypto = {
      encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
      decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
    },
    transport = { Write = function(_, data) writes[#writes + 1] = data end },
  })
  client.session = Driver.CompanionSession.new("out", "in", client.crypto)
  client.state = "CONNECTED"
  Driver.Companion.client = client
  Driver.Companion.menu_tap_on_select_pending = false
  Driver.Companion.menu_tap_last_at_ms = nil
  local saved_deferred = Driver.Companion.launch.deferred
  Driver.Companion.launch.deferred = nil

  local env = { client = client, writes = writes }

  function env.hid_commands()
    local found = {}
    for _, data in ipairs(writes) do
      local decoded = client.session:try_decode(data)
      local message = decoded and Driver.OPACK.decode(decoded.payload)
      if message and message._i == "_hidC" then
        found[#found + 1] = message._c._hidC
      end
    end
    return found
  end

  function env.restore()
    Driver.Companion.client = nil
    Driver.Companion.menu_tap_on_select_pending = false
    Driver.Companion.menu_tap_last_at_ms = nil
    Driver.Companion.launch.deferred = saved_deferred
  end

  return env
end

function tests.menu_tap_on_select_waits_for_session_then_sends()
  local old_properties = Properties
  Properties = { ["Send Menu Tap on ON"] = "True" }
  local env = menu_tap_env()

  local requested = Driver.C4Driver.request_menu_tap_on_select()
  assert_eq(requested, true, "tap requested when the property is enabled")
  assert_eq(Driver.Companion.menu_tap_on_select_pending, true, "tap held until session ready")
  assert_eq(#env.hid_commands(), 0, "nothing sent before the session is ready")

  env.client.state = "SESSION_ACTIVE"
  env.client:on_ready_for_commands()

  local hids = env.hid_commands()
  assert_eq(#hids > 0, true, "Menu tap sent once the session is ready")
  assert_eq(hids[1], 5, "the tap is the MENU HID command")
  assert_eq(Driver.Companion.menu_tap_on_select_pending, false, "pending intent consumed")

  local before = #env.hid_commands()
  env.client:on_ready_for_commands()
  assert_eq(#env.hid_commands(), before, "tap is not resent on a later flush")

  env.restore()
  Properties = old_properties
end

function tests.menu_tap_on_select_is_off_by_default()
  local old_properties = Properties
  Properties = {}
  local env = menu_tap_env()

  local requested = Driver.C4Driver.request_menu_tap_on_select()
  assert_eq(requested, false, "no tap when the property is unset")
  assert_eq(Driver.Companion.menu_tap_on_select_pending, false, "nothing pending")

  env.client.state = "SESSION_ACTIVE"
  env.client:on_ready_for_commands()
  assert_eq(#env.hid_commands(), 0, "no HID traffic when disabled")

  Properties = { ["Send Menu Tap on ON"] = "False" }
  assert_eq(Driver.C4Driver.request_menu_tap_on_select(), false, "explicit False disables the tap")

  env.restore()
  Properties = old_properties
end

function tests.menu_tap_on_select_dropped_when_room_turns_off()
  local old_properties = Properties
  Properties = { ["Send Menu Tap on ON"] = "True" }
  local env = menu_tap_env()

  Driver.C4Driver.request_menu_tap_on_select()
  assert_eq(Driver.Companion.menu_tap_on_select_pending, true, "tap pending while unreachable")

  local cancelled = Driver.C4Driver.cancel_menu_tap_on_select("room off")
  assert_eq(cancelled, true, "cancel reports it dropped a pending tap")
  assert_eq(Driver.Companion.menu_tap_on_select_pending, false, "pending tap dropped")

  env.client.state = "SESSION_ACTIVE"
  env.client:on_ready_for_commands()
  assert_eq(#env.hid_commands(), 0, "no tap fires into a room that was turned off")

  assert_eq(Driver.C4Driver.cancel_menu_tap_on_select("again"), false,
    "cancelling with nothing pending is a no-op")

  env.restore()
  Properties = old_properties
end

function tests.menu_tap_on_select_debounces_duplicate_on()
  local old_properties = Properties
  local old_now_ms = Driver.C4Driver.now_ms
  Properties = { ["Send Menu Tap on ON"] = "True" }
  local env = menu_tap_env()

  local now = 10000
  Driver.C4Driver.now_ms = function() return now end
  env.client.state = "SESSION_ACTIVE"

  assert_eq(Driver.C4Driver.request_menu_tap_on_select(), true, "first ON taps")
  now = now + 200
  assert_eq(Driver.C4Driver.request_menu_tap_on_select(), false, "duplicate ON suppressed")
  assert_eq(#env.hid_commands(), 2, "one tap is one press plus one release")

  now = now + Driver.Companion.menu_tap_debounce_ms + 1
  assert_eq(Driver.C4Driver.request_menu_tap_on_select(), true, "later ON taps again")
  assert_eq(#env.hid_commands(), 4, "second tap delivered")

  Driver.C4Driver.now_ms = old_now_ms
  env.restore()
  Properties = old_properties
end

-- Selecting a Mini App sends ON ~9ms before the SET_INPUT carrying the launch,
-- so the tap must not have gone out by the time the launch is issued.
function tests.menu_tap_on_select_is_superseded_by_a_launch()
  local old_properties = Properties
  local old_c4 = C4
  local old_set_timer = SetTimer
  local old_cancel_timer = CancelTimer
  Properties = { ["Send Menu Tap on ON"] = "True" }
  local env = menu_tap_env()
  env.client.state = "SESSION_ACTIVE"

  local scheduled, cancelled = {}, {}
  C4 = { GetDeviceID = function() return 0 end }
  SetTimer = function(timer_name, _, callback) scheduled[timer_name] = callback end
  CancelTimer = function(timer_name)
    cancelled[timer_name] = true
    scheduled[timer_name] = nil
  end

  assert_eq(Driver.C4Driver.request_menu_tap_on_select(), true, "ON requests the tap")
  assert_eq(#env.hid_commands(), 0, "tap is held, not sent on the ON")
  assert_eq(scheduled[Driver.Companion.menu_tap_timer] ~= nil, true, "grace timer armed")

  Driver.C4Driver.start_launch("com.att.tv")
  assert_eq(Driver.Companion.menu_tap_on_select_pending, false, "launch drops the pending tap")
  assert_eq(cancelled[Driver.Companion.menu_tap_timer], true, "launch cancels the grace timer")

  for _, hid in ipairs(env.hid_commands()) do
    assert_eq(hid ~= 5, true, "no MENU ever reaches the Apple TV")
  end

  Driver.C4Driver.reset_launch("test cleanup")
  C4 = old_c4
  SetTimer = old_set_timer
  CancelTimer = old_cancel_timer
  env.restore()
  Properties = old_properties
end

function tests.menu_tap_on_select_fires_when_no_launch_follows()
  local old_properties = Properties
  local old_c4 = C4
  local old_set_timer = SetTimer
  local old_cancel_timer = CancelTimer
  Properties = { ["Send Menu Tap on ON"] = "True" }
  local env = menu_tap_env()
  env.client.state = "SESSION_ACTIVE"

  local scheduled = {}
  C4 = { GetDeviceID = function() return 0 end }
  SetTimer = function(timer_name, _, callback) scheduled[timer_name] = callback end
  CancelTimer = function(timer_name) scheduled[timer_name] = nil end

  Driver.C4Driver.request_menu_tap_on_select()
  local grace = scheduled[Driver.Companion.menu_tap_timer]
  assert_eq(grace ~= nil, true, "grace timer armed")

  grace()
  local hids = env.hid_commands()
  assert_eq(#hids, 2, "tap delivered once the grace expires")
  assert_eq(hids[1], 5, "the tap is the MENU HID command")
  assert_eq(Driver.Companion.menu_tap_on_select_pending, false, "pending intent consumed")

  C4 = old_c4
  SetTimer = old_set_timer
  CancelTimer = old_cancel_timer
  env.restore()
  Properties = old_properties
end

function tests.queued_command_does_not_reenter_connect_while_connecting()
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    transport = { Write = function() end },
  })
  local connect_calls = 0
  client.connecting = true
  client.connect = function()
    connect_calls = connect_calls + 1
  end

  client:send_or_queue_opack("FetchLaunchableApplicationsEvent", {}, 2)
  assert_eq(connect_calls, 0, "queued command did not re-enter connect")
  assert_eq(#client.pending_commands, 1, "command queued for session active")
end

function tests.queued_command_reconnects_from_error_state_once()
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    transport = { Write = function() end },
  })
  local connect_calls = 0
  client.state = "ERROR"
  client.connect = function()
    connect_calls = connect_calls + 1
    client.connecting = true
  end

  client:send_or_queue_opack("FetchLaunchableApplicationsEvent", {}, 2)
  client:send_or_queue_opack(
    "_launchApp", { _bundleID = "com.netflix.Netflix" }, 2)
  assert_eq(connect_calls, 1, "queued commands reconnect from error once")
  assert_eq(#client.pending_commands, 2, "commands queued while reconnecting")
end

function tests.queued_command_queue_is_bounded()
  local old_max = Driver.Companion.pending_commands_max
  Driver.Companion.pending_commands_max = 3
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    transport = { Write = function() end },
  })
  client.connecting = true
  client.connect = function() end

  for i = 1, 5 do
    client:send_or_queue_opack("_launchApp", { _bundleID = "app" .. tostring(i) }, 2)
  end

  Driver.Companion.pending_commands_max = old_max
  assert_eq(#client.pending_commands, 3, "pending Companion commands capped")
  assert_eq(client.pending_commands[1].content._bundleID, "app3", "oldest queued command dropped")
  assert_eq(client.pending_commands[3].content._bundleID, "app5", "newest queued command retained")
end

function tests.companion_receive_rejects_oversized_declared_frame_length()
  local old_max = Driver.Companion.max_frame_bytes
  Driver.Companion.max_frame_bytes = 64
  local client = Driver.CompanionClient.new({})

  local header = string.char(Driver.CompanionFrame.E_OPACK) .. Driver.Bytes.u24be(4096)
  local ok, err = pcall(function() client:receive(header) end)

  Driver.Companion.max_frame_bytes = old_max
  assert_eq(ok, false, "oversized declared frame length rejected")
  assert(tostring(err):find("frame declares 4100 bytes", 1, true),
    "error names the declared frame size")
  assert_eq(client.buffer, "", "rejected frame clears the receive buffer")
end

function tests.companion_receive_tolerates_burst_larger_than_frame_cap()
  local old_max = Driver.Companion.max_frame_bytes
  Driver.Companion.max_frame_bytes = 256
  local client = Driver.CompanionClient.new({})

  local handled = {}
  client.handle_frame = function(_, frame) handled[#handled + 1] = frame end

  local frames = {}
  for i = 1, 40 do
    frames[#frames + 1] = Driver.CompanionFrame.encode(Driver.CompanionFrame.U_OPACK,
      string.rep(string.char(i), 100))
  end
  local burst = table.concat(frames)
  assert(#burst > Driver.Companion.max_frame_bytes,
    "burst must exceed the single-frame cap for this test to mean anything")

  local ok, err = pcall(function() client:receive(burst) end)

  Driver.Companion.max_frame_bytes = old_max
  assert_eq(ok, true, "burst of small frames accepted: " .. tostring(err))
  assert_eq(#handled, 40, "every frame in the burst was parsed")
  assert_eq(client.buffer, "", "burst fully drained")
end

function tests.companion_receive_keeps_partial_frame_after_burst()
  local old_max = Driver.Companion.max_frame_bytes
  Driver.Companion.max_frame_bytes = 256
  local client = Driver.CompanionClient.new({})

  local handled = {}
  client.handle_frame = function(_, frame) handled[#handled + 1] = frame end

  local whole = Driver.CompanionFrame.encode(Driver.CompanionFrame.U_OPACK, string.rep("a", 100))
  local split = Driver.CompanionFrame.encode(Driver.CompanionFrame.U_OPACK, string.rep("b", 100))

  local ok, err = pcall(function()
    client:receive(whole .. split:sub(1, 40))
    client:receive(split:sub(41))
  end)

  Driver.Companion.max_frame_bytes = old_max
  assert_eq(ok, true, "split frame reassembled: " .. tostring(err))
  assert_eq(#handled, 2, "both frames delivered once complete")
  assert_eq(handled[2].payload, string.rep("b", 100), "reassembled payload intact")
  assert_eq(client.buffer, "", "buffer drained after reassembly")
end

function tests.companion_dispose_clears_heavy_state_and_callbacks()
  local close_called = false
  local client = Driver.CompanionClient.new({
    credentials = { ltpk = "ltpk" },
    crypto = {},
    host = "192.0.2.10",
    port = 49153,
    transport = { close = function() close_called = true end },
    on_state = function() end,
    on_message = function() end,
    on_paired = function() end,
    on_pair_setup_m2 = function() end,
    on_connection_refused = function() end,
  })
  client.pending_commands = { { identifier = "_launchApp" } }
  client.pending_responses = { [1] = { on_response = function() end } }
  client.verifier = {}
  client.pair_setup = {}

  client:dispose()

  assert_eq(close_called, true, "dispose closes Companion transport")
  assert_eq(client.credentials, nil, "dispose clears Companion credentials")
  assert_eq(client.crypto, nil, "dispose clears Companion crypto")
  assert_eq(client.host, nil, "dispose clears Companion host")
  assert_eq(#client.pending_commands, 0, "dispose clears queued commands")
  assert_eq(next(client.pending_responses), nil, "dispose clears pending responses")
  assert_eq(client.on_state, nil, "dispose clears state callback")
  assert_eq(client.on_message, nil, "dispose clears message callback")
  assert_eq(client.verifier, nil, "dispose clears pair verifier")
  assert_eq(client.pair_setup, nil, "dispose clears pair setup")
end

function tests.companion_state_detail_reaches_the_property_only()
  local states = {}
  local client = Driver.CompanionClient.new({
    on_state = function(state, detail) states[#states + 1] = tostring(state) .. "|" .. tostring(detail) end,
  })
  client:set_state("DISCONNECTED", "network down")
  assert_eq(client.state, "DISCONNECTED", "state has no detail in it")
  assert_eq(client:needs_reconnect(), true, "disconnected reconnects")
  client:set_state("ERROR", "failed")
  assert_eq(client:needs_reconnect(), true, "error reconnects")
  client:set_state("SESSION_ACTIVE")
  assert_eq(client:needs_reconnect(), false, "active session does not reconnect")
  assert_eq(table.concat(states, ","), "DISCONNECTED|network down,ERROR|failed,SESSION_ACTIVE|nil", "callback")
end

function tests.queued_hid_commands_are_coalesced_while_connecting()
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    transport = { Write = function() end },
  })
  client.connecting = true
  client.connect = function() end

  client:send_or_queue_opack("_hidC", { _hidC = 5, _hBtS = 1 }, 2)
  client:send_or_queue_opack("_hidC", { _hidC = 5, _hBtS = 2 }, 2)
  client:send_or_queue_opack("_hidC", { _hidC = 5, _hBtS = 1 }, 2)
  client:send_or_queue_opack("_hidC", { _hidC = 5, _hBtS = 2 }, 2)
  client:send_or_queue_opack("_hidC", { _hidC = 1, _hBtS = 1 }, 2)

  assert_eq(#client.pending_commands, 3, "queued HID commands coalesced by button")
  assert_eq(client.pending_commands[1].content._hidC, 5, "menu HID retained")
  assert_eq(client.pending_commands[1].content._hBtS, 1, "menu press retained")
  assert_eq(client.pending_commands[2].content._hidC, 5, "menu release retained")
  assert_eq(client.pending_commands[2].content._hBtS, 2, "menu release retained")
  assert_eq(client.pending_commands[3].content._hidC, 1, "different HID retained")
end

function tests.priority_pending_commands_flush_before_normal_queue()
  local writes = {}
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    crypto = {
      encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
      decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
    },
    transport = { Write = function(_, data) writes[#writes + 1] = data end },
  })
  client.session = Driver.CompanionSession.new("out", "in", client.crypto)
  client.state = "SESSION_ACTIVE"
  client.pending_commands = {
    { identifier = "_launchApp", content = { _bundleID = "com.att.tv" }, message_type = 2 },
    { identifier = "_hidC", content = { _hidC = 7, _hBtS = 1 }, message_type = 2, priority = true },
    { identifier = "_hidC", content = { _hidC = 7, _hBtS = 2 }, message_type = 2, priority = true },
  }

  client:flush_pending_commands({ priority_only = true })

  assert_eq(#writes, 2, "priority flush writes only power-off tap")
  assert_eq(#client.pending_commands, 1, "normal command remains queued")
  assert_eq(client.pending_commands[1].identifier, "_launchApp", "normal queued launch remains")
end

function tests.companion_pending_responses_expire_by_ttl()
  local writes = {}
  local now = 1000
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    crypto = {
      encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
      decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
    },
    transport = { Write = function(_, data) writes[#writes + 1] = data end },
    response_timeout_ms = 5000,
  })
  client.now_ms = function() return now end
  client.session = Driver.CompanionSession.new("out", "in", client.crypto)
  client.state = "SESSION_ACTIVE"

  local request = client:send_or_queue_opack("FetchLaunchableApplicationsEvent", {}, 2)
  assert(client.pending_responses[request._x] ~= nil, "pending response stored")
  now = 5999
  client:cleanup_pending_responses()
  assert(client.pending_responses[request._x] ~= nil, "pending response retained before ttl")
  now = 6001
  local expired = client:cleanup_pending_responses()
  assert_eq(expired, 1, "expired response count")
  assert_eq(client.pending_responses[request._x], nil, "pending response expired")
end

function tests.active_session_command_reuses_connection()
  local writes = {}
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    crypto = {
      encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
      decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
    },
    transport = { Write = function(_, data) writes[#writes + 1] = data end },
  })
  local connect_calls = 0
  client.connect = function() connect_calls = connect_calls + 1 end
  client.session = Driver.CompanionSession.new("out", "in", client.crypto)
  client.state = "SESSION_ACTIVE"

  client:send_or_queue_opack("FetchLaunchableApplicationsEvent", {}, 2)
  assert_eq(connect_calls, 0, "active session command does not reconnect")
  assert_eq(#client.pending_commands, 0, "active command is not queued")
  assert_eq(#writes, 1, "active command writes immediately")
  assert(client.last_tx_ms ~= nil, "last tx timestamp recorded")
end

function tests.companion_sent_messages_are_bounded()
  local old_sent = Driver.Companion.sent_messages
  local old_max = Driver.Companion.sent_messages_max
  Driver.Companion.sent_messages = {}
  Driver.Companion.sent_messages_max = 3

  for i = 1, 5 do
    Driver.Companion.record_sent_message({ _i = "m" .. tostring(i) })
  end

  assert_eq(#Driver.Companion.sent_messages, 3, "sent message ring length")
  assert_eq(Driver.Companion.sent_messages[1]._i, "m3", "oldest retained message")
  assert_eq(Driver.Companion.sent_messages[3]._i, "m5", "newest retained message")

  Driver.Companion.sent_messages = old_sent
  Driver.Companion.sent_messages_max = old_max
end

function tests.driver_destroy_closes_client_and_cancels_timers()
  local old_cancel_timer = CancelTimer
  local old_client = Driver.Companion.client
  local old_airplay_client = Driver.AirPlay.control_client
  local old_monitor_enabled = Driver.AirPlay.monitor_enabled
  local cancelled = {}
  local closed = false
  local airplay_closed = false

  CancelTimer = function(name)
    cancelled[#cancelled + 1] = name
  end
  Driver.Companion.client = {
    close = function()
      closed = true
    end,
  }
  Driver.AirPlay.control_client = {
    close = function()
      airplay_closed = true
    end,
  }
  Driver.AirPlay.monitor_enabled = true

  Driver.C4MiniApps.active_handoff_timers = {
    ["AppleTV_verify_native_handoff_42"] = true,
    ["AppleTV_verify_handoff_42"] = true,
    ["AppleTV_native_driver_handoff_42"] = true,
    ["AppleTV_reselect_passthrough_42"] = true,
  }

  Driver.C4Driver.destroy()

  assert_eq(closed, true, "destroy closes Companion client")
  assert_eq(airplay_closed, true, "destroy closes AirPlay client")
  assert_eq(Driver.Companion.client, nil, "destroy clears client")
  assert_eq(Driver.AirPlay.control_client, nil, "destroy clears AirPlay client")
  assert_eq(Driver.AirPlay.monitor_enabled, false, "destroy disables AirPlay monitor")
  assert_contains(cancelled, "AppleTV_reselect_passthrough_42", "passthrough timer cancelled")
  assert_contains(cancelled, "AppleTV_companion_watchdog", "Companion watchdog timer cancelled")
  assert_contains(cancelled, "AppleTV_airplay_monitor_start", "AirPlay monitor start timer cancelled")
  assert_contains(cancelled, "AppleTV_airplay_monitor_retry", "AirPlay monitor retry timer cancelled")
  assert_contains(cancelled, "AppleTV_airplay_monitor_watchdog", "AirPlay monitor watchdog timer cancelled")
  assert_contains(cancelled, "AppleTV_airplay_monitor_start_watchdog", "AirPlay start watchdog cancelled")
  assert_contains(cancelled, "AppleTV_verify_native_handoff_42", "native handoff verify timer cancelled")
  assert_contains(cancelled, "AppleTV_verify_handoff_42", "room selection verify timer cancelled")
  assert_eq(next(Driver.C4MiniApps.active_handoff_timers), nil, "handoff timer registry cleared")

  CancelTimer = old_cancel_timer
  Driver.Companion.client = old_client
  Driver.AirPlay.control_client = old_airplay_client
  Driver.AirPlay.monitor_enabled = old_monitor_enabled
end

function tests.handoff_verify_timers_are_registered_for_cancellation()
  local old_c4 = C4
  local old_set_timer = SetTimer
  local old_registry = Driver.C4MiniApps.active_handoff_timers
  local armed = {}

  C4 = {
    GetDriverConfigInfo = function() return "Apple TV Companion" end,
    GetDeviceID = function() return 0 end,
    GetDeviceVariable = function() return 99 end,
    SendToDevice = function() end,
  }
  SetTimer = function(name) armed[#armed + 1] = name end
  Driver.C4MiniApps.active_handoff_timers = {}

  local ok, err = pcall(function()
    Driver.C4MiniApps.verify_native_handoff(42, 99, 98)
    assert_contains(armed, "AppleTV_verify_native_handoff_42", "native handoff verify timer armed")
    assert_eq(Driver.C4MiniApps.active_handoff_timers["AppleTV_verify_native_handoff_42"], true,
      "native handoff verify timer registered for cancellation")

    Driver.C4MiniApps.verify_room_selection(42, 99, "test")
    assert_contains(armed, "AppleTV_verify_handoff_42", "room selection verify timer armed")
    assert_eq(Driver.C4MiniApps.active_handoff_timers["AppleTV_verify_handoff_42"], true,
      "room selection verify timer registered for cancellation")
  end)

  C4 = old_c4
  SetTimer = old_set_timer
  Driver.C4MiniApps.active_handoff_timers = old_registry
  if not ok then error(err, 2) end
end

function tests.import_credentials_closes_existing_companion_client()
  local old_client = Driver.Companion.client
  local old_credentials = Driver.Companion.credentials
  local old_state = Driver.state
  local old_test_storage = Driver._test_storage
  local closed = false
  Driver.Companion.client = {
    close = function()
      closed = true
    end,
  }
  Driver.state = {}
  Driver._test_storage = {}

  Driver.C4Driver.import_credentials(table.concat({
    Driver.Bytes.hex(bytes_range(0, 31)),
    Driver.Bytes.hex(bytes_range(32, 63)),
    Driver.Bytes.hex("ATV-ID"),
    Driver.Bytes.hex("CLIENT-ID"),
  }, ":"))

  assert_eq(closed, true, "existing Companion client closed on import")
  assert_eq(Driver.Companion.client, nil, "Companion client cleared on import")

  Driver.Companion.client = old_client
  Driver.Companion.credentials = old_credentials
  Driver.state = old_state
  Driver._test_storage = old_test_storage
end

function tests.build_companion_client_closes_replaced_client()
  local old_client = Driver.Companion.client
  local closed = false
  Driver.Companion.client = {
    close = function()
      closed = true
    end,
  }

  local client = Driver.C4Driver.build_companion_client("192.0.2.10", {})

  assert_eq(closed, true, "replaced Companion client closed")
  assert_eq(Driver.Companion.client, client, "new Companion client installed")

  Driver.Companion.client = old_client
end

function tests.companion_read_error_closes_transport()
  local old_c4 = C4
  local callbacks = {}
  local close_called = false
  local read_up_to_calls = 0
  C4 = {
    CreateTCPClient = function()
      local tcp = {
        OnConnect = function(self, cb) callbacks.connect = cb; return self end,
        OnRead = function(self, cb) callbacks.read = cb; return self end,
        OnDisconnect = function(self, cb) callbacks.disconnect = cb; return self end,
        OnError = function(self, cb) callbacks.error = cb; return self end,
        Connect = function(self)
          callbacks.connect(self)
          return self
        end,
        ReadUpTo = function()
          read_up_to_calls = read_up_to_calls + 1
          return true
        end,
        Close = function()
          close_called = true
        end,
      }
      return tcp
    end,
  }

  local client = Driver.CompanionClient.new({})
  client:connect("192.0.2.10", 49153)
  client.receive = function()
    error("boom")
  end
  callbacks.read(client.transport, "bad")

  assert_eq(close_called, true, "transport closed after receive error")
  assert_eq(client.transport, nil, "transport cleared after receive error")
  assert_eq(client.connected, false, "client runtime state cleared")
  assert_eq(read_up_to_calls, 1, "read loop not rescheduled after receive error")
  assert_eq(client.state, "ERROR", "client state records receive error")
  assert(client.state_detail:find("boom", 1, true), "client keeps the error detail")

  C4 = old_c4
end

function tests.airplay_control_connect_is_guarded_while_pending()
  local old_c4 = C4
  local callbacks = {}
  local connect_calls = 0
  local writes = 0
  C4 = {
    CreateTCPClient = function()
      local tcp = {
        OnConnect = function(self, cb) callbacks.connect = cb; return self end,
        OnRead = function(self, cb) callbacks.read = cb; return self end,
        OnDisconnect = function(self, cb) callbacks.disconnect = cb; return self end,
        OnError = function(self, cb) callbacks.error = cb; return self end,
        Connect = function(self)
          connect_calls = connect_calls + 1
          return self
        end,
        ReadUpTo = function() return true end,
        Write = function()
          writes = writes + 1
          return true
        end,
      }
      return tcp
    end,
  }
  local credentials = Driver.Credentials.parse(table.concat({
    Driver.Bytes.hex(bytes_range(0, 31)),
    Driver.Bytes.hex(bytes_range(32, 63)),
    Driver.Bytes.hex("ATV-ID"),
    Driver.Bytes.hex("CLIENT-ID"),
  }, ":"))
  local fake_crypto = {
    generate_x25519_keypair = function()
      return { private_key = "private-key", public_key = bytes_range(64, 95) }
    end,
  }

  local client = Driver.AirPlayControlClient.new({
    host = "192.0.2.10",
    port = 7000,
    credentials = credentials,
    crypto = fake_crypto,
  })

  client:connect()
  client:connect()
  assert_eq(connect_calls, 1, "second pending connect does not create another TCP client")
  callbacks.connect(client.transport)
  assert_eq(client.connected, true, "client marked connected")
  client:connect()
  assert_eq(connect_calls, 1, "connected connect call reuses existing TCP client")
  assert_eq(writes, 1, "Pair-Verify start written once")

  C4 = old_c4
end

function tests.airplay_control_close_releases_nested_channels_and_callbacks()
  local event_closed = false
  local data_closed = false
  local transport_closed = false
  local client = Driver.AirPlayControlClient.new({
    credentials = { type = "HAP" },
    crypto = {},
    on_info = function() end,
    on_tunnel_setup = function() end,
    on_activity = function() end,
    on_error = function() end,
    on_disconnect = function() end,
    on_state = function() end,
  })
  client.event_channel = { close = function() event_closed = true end }
  client.data_channel = { close = function() data_closed = true end }
  client.transport = { close = function() transport_closed = true end }
  client.raw_buffer = "raw"
  client.http_buffer = "http"
  client.verifier = {}
  client.session = { encrypted_buffer = "ciphertext" }
  client.connected = true
  client.rtsp_session_id = "session"
  client.data_seed = "seed"
  client.pending_control_keys = { output_key = "out", input_key = "in" }

  client:close()

  assert_eq(event_closed, true, "AirPlay close closes event channel")
  assert_eq(data_closed, true, "AirPlay close closes data channel")
  assert_eq(transport_closed, true, "AirPlay close closes transport")
  assert_eq(client.event_channel, nil, "AirPlay close clears event channel")
  assert_eq(client.data_channel, nil, "AirPlay close clears data channel")
  assert_eq(client.transport, nil, "AirPlay close clears transport")
  assert_eq(client.raw_buffer, "", "AirPlay close clears raw buffer")
  assert_eq(client.http_buffer, "", "AirPlay close clears HTTP buffer")
  assert_eq(client.verifier, nil, "AirPlay close clears verifier")
  assert_eq(client.session, nil, "AirPlay close clears session")
  assert_eq(client.connected, false, "AirPlay close clears connected flag")
  assert_eq(client.rtsp_session_id, nil, "AirPlay close clears RTSP session")
  assert_eq(client.data_seed, nil, "AirPlay close clears data seed")
  assert_eq(client.pending_control_keys, nil, "AirPlay close clears pending control keys")
  assert_eq(client.on_error, nil, "AirPlay close clears error callback")
  assert_eq(client.on_disconnect, nil, "AirPlay close clears disconnect callback")
  assert_eq(client.credentials, nil, "AirPlay close clears credentials")
  assert_eq(client.crypto, nil, "AirPlay close clears crypto")
end

function tests.opack_launch_request_roundtrip()
  Driver.Companion.tx = 0
  local request, frame = Driver.Companion.encode_opack_request("_launchApp", {
    _bundleID = "com.netflix.Netflix",
  }, 2)

  assert_table_has(request, "_i", "_launchApp")
  assert_table_has(request, "_t", 2)
  assert_table_has(request._c, "_bundleID", "com.netflix.Netflix")

  local decoded_frame = Driver.CompanionFrame.try_decode(frame)
  local decoded_request = Driver.OPACK.decode(decoded_frame.payload)
  assert_table_has(decoded_request, "_i", "_launchApp")
  assert_table_has(decoded_request, "_t", 2)
  assert_table_has(decoded_request._c, "_bundleID", "com.netflix.Netflix")
end

function tests.opack_decodes_extended_scalar_and_containers()
  assert_eq(Driver.OPACK.decode(string.char(0x07)), -1, "0x07 small integer")

  local endless_data = Driver.OPACK.decode(string.char(
    0x9F,
    0x72, 0xAA, 0xBB,
    0x71, 0xCC,
    0x03
  ))
  assert_eq(endless_data.__opack_type, "bytes", "0x9f returns bytes")
  assert_eq(Driver.Bytes.hex(endless_data.data), "aabbcc", "0x9f joins byte chunks")

  local flagged_dict = Driver.OPACK.decode(string.char(
    0xF2,
    0x41, string.byte("a"), 0x09,
    0x41, string.byte("b"), 0x0A
  ))
  assert_eq(flagged_dict.a, 1, "0xf2 first entry")
  assert_eq(flagged_dict.b, 2, "0xf2 second entry")
end

function tests.opack_requests_match_pyatv_source_vectors()
  local vectors = {
    {
      name = "launch bundle",
      request = { _i = "_launchApp", _t = 2, _c = { _bundleID = "com.netflix.Netflix" }, _x = 1 },
      hex = "e4425f694a5f6c61756e6368417070425f740a425f63e1495f62756e646c65494453636f6d2e6e6574666c69782e4e6574666c6978425f7809",
    },
    {
      name = "launch url",
      request = { _i = "_launchApp", _t = 2, _c = { _urlS = "https://www.netflix.com/title/80234304" }, _x = 2 },
      hex = "e4425f694a5f6c61756e6368417070425f740a425f63e1455f75726c53612668747470733a2f2f7777772e6e6574666c69782e636f6d2f7469746c652f3830323334333034425f780a",
    },
    {
      name = "fetch apps",
      request = { _i = "FetchLaunchableApplicationsEvent", _t = 2, _c = {}, _x = 3 },
      hex = "e4425f696046657463684c61756e636861626c654170706c69636174696f6e734576656e74425f740a425f63e0425f780b",
    },
    {
      name = "hid up release",
      request = { _i = "_hidC", _t = 2, _c = { _hBtS = 2, _hidC = 1 }, _x = 4 },
      hex = "e4425f69455f68696443425f740a425f63e2455f684274530aa109425f780c",
    },
    {
      name = "session start",
      request = { _i = "_sessionStart", _t = 2, _c = { _srvT = "com.apple.tvremoteservices", _sid = 123456 }, _x = 5 },
      hex = "e4425f694d5f73657373696f6e5374617274425f740a425f63e2455f737276545a636f6d2e6170706c652e747672656d6f74657365727669636573445f7369643240e20100425f780d",
    },
  }

  for _, vector in ipairs(vectors) do
    assert_eq(Driver.Bytes.hex(Driver.Companion.encode_request_payload(vector.request)), vector.hex, vector.name)
  end
end

function tests.mini_app_launch_from_registered_binding()
  local old_last_launch_id = Driver.C4MiniApps.last_launch_id
  local old_last_launch_at_ms = Driver.C4MiniApps.last_launch_at_ms
  Driver.C4MiniApps.last_launch_id = nil
  Driver.C4MiniApps.last_launch_at_ms = nil
  Driver.Companion.sent_messages = {}
  Driver.C4MiniApps.bindings[3101] = {
    name = "Netflix",
    service_id = "com.netflix.Netflix",
  }

  ReceivedFromProxy(3101, "SELECT", {})

  local last = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(last, "_i", "_launchApp")
  assert_table_has(last._c, "_bundleID", "com.netflix.Netflix")
  Driver.C4MiniApps.last_launch_id = old_last_launch_id
  Driver.C4MiniApps.last_launch_at_ms = old_last_launch_at_ms
end

function tests.mini_app_launch_debounces_duplicate_switcher_burst()
  local old_c4 = C4
  local old_now_ms = Driver.C4MiniApps.now_ms
  local old_last_launch_id = Driver.C4MiniApps.last_launch_id
  local old_last_launch_at_ms = Driver.C4MiniApps.last_launch_at_ms
  local old_app_list = Driver.Companion.app_list
  local old_app_rows = Driver.Companion.app_list_rows
  Driver.C4MiniApps.last_launch_id = nil
  Driver.C4MiniApps.last_launch_at_ms = nil
  Driver.C4MiniApps.now_ms = function() return 100000 end
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetBoundConsumerDevices = function(_, device_id, binding_id)
      assert_eq(device_id, 42, "device id")
      assert_eq(binding_id, 5002, "switcher binding")
      return { [9001] = "App Switcher" }
    end,
    GetBoundProviderDevice = function(_, device_id, binding_id)
      if device_id == 9001 and binding_id == 3103 then
        return 9103
      end
      if device_id == 9103 and binding_id == 5001 then
        return 9203
      end
      return nil
    end,
    GetDeviceVariables = function(_, device_id)
      assert_eq(device_id, 9203, "app device id")
      return {
        { name = "APP_NAME", value = "YouTube" },
        { name = "UM_APPLETV", value = "YouTube" },
      }
    end,
  }
  Driver.Companion.app_list = {
    ["com.google.ios.youtube"] = "YouTube",
  }
  Driver.Companion.app_list_rows = {
    { name = "YouTube", identifier = "com.google.ios.youtube" },
  }
  Driver.Companion.sent_messages = {}

  ReceivedFromProxy(5002, "SET_INPUT", { INPUT = "3103" })
  ReceivedFromProxy(5002, "SET_INPUT", { INPUT = "3103" })

  assert_eq(#Driver.Companion.sent_messages, 1, "duplicate SET_INPUT sends one launch")
  assert_eq(Driver.Companion.sent_messages[1]._c._bundleID, "com.google.ios.youtube", "launched YouTube")

  C4 = old_c4
  Driver.C4MiniApps.now_ms = old_now_ms
  Driver.C4MiniApps.last_launch_id = old_last_launch_id
  Driver.C4MiniApps.last_launch_at_ms = old_last_launch_at_ms
  Driver.Companion.app_list = old_app_list
  Driver.Companion.app_list_rows = old_app_rows
end

local function launch_test_client(writes)
  writes = writes or {}
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    crypto = {
      encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
      decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
    },
    transport = { Write = function(_, data) writes[#writes + 1] = data end },
  })
  client.session = Driver.CompanionSession.new("out", "in", client.crypto)
  client.state = "SESSION_ACTIVE"
  return client
end

local function run_launch_test(fn)
  local saved = {
    C4 = C4,
    SetTimer = SetTimer,
    CancelTimer = CancelTimer,
    client = Driver.Companion.client,
    pending = Driver.Companion.launch.pending,
    generation = Driver.Companion.session_generation,
    sent = Driver.Companion.sent_messages,
    current_app = Driver.Companion.current_app,
    app_list = Driver.Companion.app_list,
    now_ms = Driver.C4Driver.now_ms,
    deferred = Driver.Companion.launch.deferred,
  }
  local env = { armed = {}, cancelled = {} }
  C4 = { GetTime = function() return 1000 end }
  SetTimer = function(name, delay, callback)
    env.armed[#env.armed + 1] = { name = name, delay = delay, callback = callback }
    return { Cancel = function() end }
  end
  CancelTimer = function(name)
    env.cancelled[#env.cancelled + 1] = name
  end
  function env.fire_last()
    local last = env.armed[#env.armed]
    assert(last, "no timer armed to fire")
    last.callback()
  end
  function env.launch_count()
    local n = 0
    for _, m in ipairs(Driver.Companion.sent_messages) do
      if m._i == "_launchApp" then n = n + 1 end
    end
    return n
  end
  Driver.Companion.client = nil
  Driver.Companion.launch.pending = nil
  Driver.Companion.launch.deferred = nil
  Driver.Companion.session_generation = 1
  Driver.Companion.sent_messages = {}
  Driver.Companion.current_app = nil
  Driver.Companion.app_list = {}

  local ok, err = pcall(fn, env)

  C4 = saved.C4
  SetTimer = saved.SetTimer
  CancelTimer = saved.CancelTimer
  Driver.Companion.client = saved.client
  Driver.Companion.launch.pending = saved.pending
  Driver.Companion.session_generation = saved.generation
  Driver.Companion.sent_messages = saved.sent
  Driver.Companion.current_app = saved.current_app
  Driver.Companion.app_list = saved.app_list
  Driver.C4Driver.now_ms = saved.now_ms
  Driver.Companion.launch.deferred = saved.deferred
  if not ok then error(err, 0) end
end

function tests.launch_confirms_on_ack_and_never_retries()
  run_launch_test(function(env)
    local writes = {}
    local client = Driver.CompanionClient.new({
      credentials = Driver.Credentials.parse(table.concat({
        Driver.Bytes.hex(string.rep("\x01", 32)),
        Driver.Bytes.hex(string.rep("\x02", 32)),
        Driver.Bytes.hex("ATV-ID"),
        Driver.Bytes.hex("CLIENT-ID"),
      }, ":")),
      crypto = {
        encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
        decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
      },
      transport = { Write = function(_, data) writes[#writes + 1] = data end },
    })
    client.session = Driver.CompanionSession.new("out", "in", client.crypto)
    client.state = "SESSION_ACTIVE"
    Driver.Companion.client = client

    Driver.C4Driver.start_launch("com.netflix.Netflix")
    assert(Driver.Companion.launch.pending ~= nil, "launch is pending until confirmed")
    local xid
    for id, pending in pairs(client.pending_responses) do
      if pending.identifier == "_launchApp" then xid = id end
    end
    assert(xid ~= nil, "launch registered a pending ack handler")
    assert(#env.armed >= 1, "confirm timer armed")
    local writes_before = #writes

    client.pending_responses[xid].on_response({})
    assert_eq(Driver.Companion.launch.pending, nil, "ack clears the pending launch")

    env.fire_last()
    assert_eq(#writes, writes_before, "no resend after a confirmed launch")
  end)
end

function tests.launch_deferred_until_the_session_is_ready()
  run_launch_test(function()
    local old_now = Driver.C4Driver.now_ms
    local now = 50000
    Driver.C4Driver.now_ms = function() return now end

    Driver.C4Driver.start_launch("com.mlb.AtBatUniversal")
    assert_eq(Driver.Companion.launch.deferred ~= nil, true, "launch intent held")
    assert_eq(Driver.Companion.launch.deferred.target, "com.mlb.AtBatUniversal", "target held")

    Driver.C4Driver.reset_launch("session teardown")
    assert_eq(Driver.Companion.launch.pending, nil, "pending launch cleared by teardown")
    assert_eq(Driver.Companion.launch.deferred ~= nil, true, "deferred intent survives teardown")

    local client = launch_test_client()
    Driver.Companion.client = client
    now = now + 800
    client:on_ready_for_commands()

    assert_eq(Driver.Companion.launch.deferred, nil, "intent consumed")
    assert_eq(Driver.Companion.launch.pending ~= nil, true, "launch re-issued once ready")
    assert_eq(Driver.Companion.launch.pending.target, "com.mlb.AtBatUniversal", "same target")

    local launched = false
    for _, message in ipairs(Driver.Companion.sent_messages) do
      if message._i == "_launchApp" and message._c and message._c._bundleID == "com.mlb.AtBatUniversal" then
        launched = true
      end
    end
    assert_eq(launched, true, "the launch reached the wire after the session came up")

    Driver.C4Driver.now_ms = old_now
  end)
end

function tests.deferred_launch_expires_and_is_dropped_on_room_off()
  run_launch_test(function()
    local old_now = Driver.C4Driver.now_ms
    local now = 50000
    Driver.C4Driver.now_ms = function() return now end

    Driver.C4Driver.start_launch("com.mlb.AtBatUniversal")
    assert_eq(Driver.Companion.launch.deferred ~= nil, true, "intent held")

    now = now + Driver.Companion.launch.defer_window_ms + 1
    local before = #Driver.Companion.sent_messages
    local client = launch_test_client()
    Driver.Companion.client = client
    client:on_ready_for_commands()
    assert_eq(Driver.Companion.launch.deferred, nil, "stale intent discarded")

    for i = before + 1, #Driver.Companion.sent_messages do
      assert_eq(Driver.Companion.sent_messages[i]._i ~= "_launchApp", true,
        "a stale intent never reaches the wire")
    end

    Driver.Companion.client = nil
    Driver.C4Driver.start_launch("com.mlb.AtBatUniversal")
    assert_eq(Driver.Companion.launch.deferred ~= nil, true, "intent held again")
    assert_eq(Driver.C4Driver.drop_deferred_launch("room off"), true, "room off drops it")
    assert_eq(Driver.Companion.launch.deferred, nil, "nothing left to replay")

    Driver.C4Driver.now_ms = old_now
  end)
end

function tests.launch_wakes_the_apple_tv_before_sending_the_launch()
  run_launch_test(function()
    local client = Driver.CompanionClient.new({
      credentials = Driver.Credentials.parse(table.concat({
        Driver.Bytes.hex(string.rep("\x01", 32)),
        Driver.Bytes.hex(string.rep("\x02", 32)),
        Driver.Bytes.hex("ATV-ID"),
        Driver.Bytes.hex("CLIENT-ID"),
      }, ":")),
      crypto = {
        encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
        decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
      },
      transport = { Write = function() end },
    })
    client.session = Driver.CompanionSession.new("out", "in", client.crypto)
    client.state = "SESSION_ACTIVE"
    Driver.Companion.client = client

    Driver.C4Driver.start_launch("com.netflix.Netflix")

    local order = {}
    for _, message in ipairs(Driver.Companion.sent_messages) do
      if message._i == "_hidC" then
        order[#order + 1] = "hid" .. tostring(message._c and message._c._hidC)
      elseif message._i == "_launchApp" then
        order[#order + 1] = "launch"
      end
    end
    assert_eq(order[1], "hid13", "WAKE press goes out first")
    assert_eq(order[2], "hid13", "WAKE release follows it")
    assert_eq(order[3], "launch", "the launch follows the wake")
    assert_eq(order[4], nil, "nothing else is sent")
  end)
end

function tests.launch_wake_is_not_queued_when_session_not_ready()
  run_launch_test(function()
    Driver.C4Driver.start_launch("com.netflix.Netflix")

    for _, message in ipairs(Driver.Companion.sent_messages) do
      assert_eq(message._i ~= "_hidC", true, "no wake recorded without a ready session")
    end
  end)
end

function tests.launch_confirms_on_foreground_event()
  run_launch_test(function()
    Driver.C4Driver.start_launch("com.netflix.Netflix")
    assert(Driver.Companion.launch.pending ~= nil, "pending before any device report")

    Driver.C4Driver.note_current_app_observed(nil)
    assert(Driver.Companion.launch.pending ~= nil, "optimistic value does not confirm")

    Driver.C4Driver.handle_companion_message({ _i = "CurrentApp", _c = { app_id = "com.netflix.Netflix" } })
    assert_eq(Driver.Companion.launch.pending, nil, "foreground event confirms the launch")
  end)
end

function tests.launch_superseded_by_external_app_change()
  run_launch_test(function(env)
    Driver.C4Driver.start_launch("com.netflix.Netflix")
    Driver.C4Driver.handle_companion_message({ _i = "CurrentApp", _c = { app_id = "com.google.ios.youtube" } })
    assert_eq(Driver.Companion.launch.pending, nil, "external app change abandons the pending launch")

    env.fire_last()
    assert_eq(env.launch_count(), 1, "superseded launch is not retried")
  end)
end

function tests.launch_superseded_via_airplay_mrp_channel()
  run_launch_test(function(env)
    Driver.C4Driver.start_launch("com.netflix.Netflix")
    Driver.C4Driver.handle_airplay_mrp_update({ app_bundle = "com.google.ios.youtube" })
    assert_eq(Driver.Companion.launch.pending, nil, "MRP app change abandons the pending launch")
    assert_eq(env.launch_count(), 1, "no relaunch after MRP supersession")
  end)
end

function tests.launch_retries_on_timeout_then_gives_up()
  run_launch_test(function(env)
    Driver.C4Driver.start_launch("com.netflix.Netflix")
    assert_eq(env.launch_count(), 1, "one launch sent initially")

    env.fire_last()
    assert_eq(env.launch_count(), 2, "timeout triggers one bounded retry")
    assert(Driver.Companion.launch.pending ~= nil, "still pending after retry")

    env.fire_last()
    assert_eq(env.launch_count(), 2, "no third attempt beyond max_attempts")
    assert_eq(Driver.Companion.launch.pending, nil, "launch tracking cleared after giving up")
  end)
end

function tests.launch_retries_on_explicit_rejection()
  run_launch_test(function(env)
    Driver.C4Driver.start_launch("com.netflix.Netflix")
    assert_eq(env.launch_count(), 1, "one launch sent initially")

    Driver.C4Driver.on_launch_error("com.netflix.Netflix", "boom")
    assert_eq(env.launch_count(), 2, "an _em rejection triggers a retry")
  end)
end

function tests.launch_is_not_resurrected_across_reconnect()
  run_launch_test(function(env)
    Driver.C4Driver.start_launch("com.netflix.Netflix")
    assert_eq(env.launch_count(), 1, "one launch sent under the current session")

    Driver.Companion.session_generation = Driver.Companion.session_generation + 1

    env.fire_last()
    assert_eq(env.launch_count(), 1, "stale launch is dropped, not replayed after reconnect")
    assert_eq(Driver.Companion.launch.pending, nil, "stale launch tracking cleared")
  end)
end

function tests.launch_is_not_queued_when_session_not_ready()
  run_launch_test(function()
    local client = Driver.CompanionClient.new({
      credentials = Driver.Credentials.parse(table.concat({
        Driver.Bytes.hex(string.rep("\x01", 32)),
        Driver.Bytes.hex(string.rep("\x02", 32)),
        Driver.Bytes.hex("ATV-ID"),
        Driver.Bytes.hex("CLIENT-ID"),
      }, ":")),
      crypto = {
        encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
        decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
      },
      transport = { Write = function() end },
    })
    client.state = "DISCONNECTED"
    client.connect = function() end
    Driver.Companion.client = client

    Driver.C4Driver.start_launch("com.netflix.Netflix")
    assert_eq(#client.pending_commands, 0, "a launch is never parked for a later flush")
  end)
end

function tests.launch_publishes_current_app_only_on_confirmation()
  run_launch_test(function()
    Properties = { ["Current App"] = "com.apple.TVWatchList" }

    Driver.C4Driver.start_launch("com.netflix.Netflix")
    assert_eq(Properties["Current App"], "com.apple.TVWatchList",
      "issuing a launch does not change Current App")

    Driver.C4Driver.confirm_launch("com.netflix.Netflix", "ack")
    assert_eq(Properties["Current App"], "com.netflix.Netflix",
      "confirmation publishes the launched app")
  end)
end

function tests.abandoned_launch_leaves_current_app_untouched()
  run_launch_test(function(env)
    Properties = { ["Current App"] = "com.apple.TVWatchList" }

    Driver.C4Driver.start_launch("com.netflix.Netflix")
    env.fire_last()
    env.fire_last()

    assert_eq(Driver.Companion.launch.pending, nil, "launch abandoned after max attempts")
    assert_eq(Properties["Current App"], "com.apple.TVWatchList",
      "an abandoned launch never claims the app")
  end)
end

function tests.mini_apps_and_companion_client_use_c4_wall_clock()
  local old_c4 = C4
  C4 = {
    GetTime = function()
      return 123456
    end,
  }

  local client = Driver.CompanionClient.new({})
  assert_eq(client:now_ms(), 123456, "Companion client wall clock")
  assert_eq(Driver.C4MiniApps.now_ms(), 123456, "mini app wall clock")
  assert_eq(Driver.MDNS.now_ms(), 123456, "mDNS wall clock")

  C4 = old_c4
end

function tests.mini_app_ignores_composer_routing_chatter()
  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5002, "BINDING_CHANGE_ACTION", { BINDING_ID = "3103", IS_BOUND = "True" })
  ReceivedFromProxy(5002, "CONNECT_OUTPUT", { OUTPUT = "2110", AUDIO = "True", VIDEO = "False" })
  assert_eq(#Driver.Companion.sent_messages, 0, "routing chatter does not send Companion commands")
end

function tests.find_app_by_name_prefers_the_entry_carrying_the_request()
  local old_app_list = Driver.Companion.app_list
  local old_app_rows = Driver.Companion.app_list_rows
  Driver.Companion.app_list_rows = {
    { name = "MLB", identifier = "com.mlb.AtBat" },
    { name = "TV", identifier = "com.apple.TVWatchList" },
    { name = "Netflix", identifier = "com.netflix.Netflix" },
  }

  local id, err = Driver.Companion.find_app_by_name("MLB TV")
  assert_eq(err, nil, "no ambiguity reported")
  assert_eq(id, "com.mlb.AtBat", "resolves MLB TV to the MLB app")

  assert_eq(Driver.Companion.find_app_by_name("Bravo TV"), nil, "generic TV suffix does not match")

  Driver.Companion.app_list_rows = {
    { name = "ESPN", identifier = "com.espn.ScoreCenter" },
    { name = "Netflix", identifier = "com.netflix.Netflix" },
  }
  assert_eq(Driver.Companion.find_app_by_name("WatchESPN"), "com.espn.ScoreCenter",
    "trailing brand resolves WatchESPN")

  Driver.Companion.app_list_rows = {
    { name = "ESPN", identifier = "com.espn.ScoreCenter" },
  }
  assert_eq(Driver.Companion.find_app_by_name("Watch ESPN Deportes Live"), nil,
    "an entry buried mid-request still must cover half of it")

  Driver.Companion.app_list_rows = {
    { name = "MLB", identifier = "com.mlb.AtBat" },
    { name = "TV", identifier = "com.apple.TVWatchList" },
    { name = "Netflix", identifier = "com.netflix.Netflix" },
  }

  assert_eq(Driver.Companion.find_app_by_name("Netflx"), nil, "typos still miss")
  Driver.Companion.app_list_rows = {
    { name = "HBO Max", identifier = "com.wbd.stream" },
  }
  assert_eq(Driver.Companion.find_app_by_name("HBO Max Go"), "com.wbd.stream", "superstring request resolves")

  Driver.Companion.app_list_rows = {
    { name = "Sports Center", identifier = "com.a.one" },
    { name = "Sports Centre", identifier = "com.b.two" },
  }
  local tied = Driver.Companion.find_app_by_name("Sports Cent")
  assert_eq(tied, "com.a.one", "equal display-name scores use stable bundle-id tiebreak")

  Driver.Companion.app_list = old_app_list
  Driver.Companion.app_list_rows = old_app_rows
end

function tests.find_app_by_name_uses_exact_prefix_fuzzy_and_bundle_tiebreaks()
  local old_app_rows = Driver.Companion.app_list_rows

  Driver.Companion.app_list_rows = {
    { name = "Apple TV", identifier = "com.example.apple-tv-catalog" },
    { name = "Apple TV", identifier = "com.apple.TVWatchList" },
    { name = "TV", identifier = "com.example.generic-tv" },
  }
  assert_eq(Driver.Companion.find_app_by_name("Apple TV", "com.apple.TVWatchList"),
    "com.apple.TVWatchList", "exact duplicate uses preferred bundle id")

  Driver.Companion.app_list_rows = {
    { name = "MLB", identifier = "com.mlb.AtBatUniversal" },
    { name = "TV", identifier = "com.apple.TVWatchList" },
  }
  assert_eq(Driver.Companion.find_app_by_name("MLB TV"), "com.mlb.AtBatUniversal",
    "leading prefix wins over generic suffix")

  Driver.Companion.app_list_rows = {
    { name = "HBO Max", identifier = "com.wbd.stream" },
  }
  assert_eq(Driver.Companion.find_app_by_name("Max"), "com.wbd.stream",
    "fuzzy containment remains the final fallback")

  Driver.Companion.app_list_rows = old_app_rows
end

function tests.mini_app_apple_tv_uses_alias_bundle_to_break_exact_name_tie()
  local old_app_rows = Driver.Companion.app_list_rows
  Driver.Companion.app_list_rows = {
    { name = "Apple TV", identifier = "com.example.apple-tv-catalog" },
    { name = "Apple TV", identifier = "com.apple.TVWatchList" },
  }

  local resolved = Driver.C4MiniApps.resolve_launch_id({
    name = "Apple TV",
    service_id = "Apple TV",
  })
  assert_eq(resolved, "com.apple.TVWatchList",
    "Apple TV mini app selects the alias bundle when display names tie")

  Driver.Companion.app_list_rows = old_app_rows
end

-- Real payload from the stock ESPN Mini App: no UM_APPLETV key, a retired
-- "WatchESPN" APP_NAME, and an Android id that normalizes to the Apple one.
function tests.mini_app_resolves_from_another_platform_bundle_id()
  local old_app_rows = Driver.Companion.app_list_rows
  Driver.Companion.app_list_rows = {
    { name = "ESPN", identifier = "com.espn.ScoreCenter" },
    { name = "Netflix", identifier = "com.netflix.Netflix" },
  }

  local resolved = Driver.C4MiniApps.resolve_launch_id({
    name = "WatchESPN",
    service_ids = {
      "34376", "com.espn.gtv", "ESPN", "com.espn.score_center",
      "APP_LAUNCH com.espn.espnplus-prod",
    },
  })
  assert_eq(resolved, "com.espn.ScoreCenter", "Shield bundle id resolves the Apple TV app")

  local by_name = Driver.C4MiniApps.resolve_launch_id({
    name = "Some Retired Name",
    service_ids = { "34376", "ESPN" },
  })
  assert_eq(by_name, "com.espn.ScoreCenter", "platform name resolves exactly")

  Driver.Companion.app_list_rows = old_app_rows
end

function tests.mini_app_service_ids_split_into_bundles_and_names()
  local bundles, names = Driver.C4MiniApps.split_service_ids({
    "551012",
    "com.apple.atve.amazon.appletv",
    "APP_LAUNCH com.apple.appletv",
    "Apple TV",
    "com.apple.appletv",
  })
  assert_eq(#bundles, 3, "three id-shaped values")
  assert_eq(bundles[2], "com.apple.appletv", "launch verb stripped from the id")
  assert_eq(#names, 2, "the numeric id and the plain name stay names")
  assert_eq(names[2], "Apple TV", "two-word name left intact")
end

function tests.mini_app_launch_resolves_mlb_tv_after_app_store_rename()
  local old_app_list = Driver.Companion.app_list
  local old_app_rows = Driver.Companion.app_list_rows
  local old_last_launch_id = Driver.C4MiniApps.last_launch_id
  local old_last_launch_at_ms = Driver.C4MiniApps.last_launch_at_ms
  Driver.C4MiniApps.last_launch_id = nil
  Driver.C4MiniApps.last_launch_at_ms = nil
  Driver.Companion.sent_messages = {}
  Driver.Companion.app_list = {
    ["com.mlb.AtBat"] = "MLB",
    ["com.apple.TVWatchList"] = "TV",
  }
  Driver.Companion.app_list_rows = {
    { name = "MLB", identifier = "com.mlb.AtBat" },
    { name = "TV", identifier = "com.apple.TVWatchList" },
  }
  Driver.C4MiniApps.bindings[3101] = {
    name = "MLB TV",
    service_id = "MLB TV",
  }

  ReceivedFromProxy(3101, "SELECT", {})

  local last = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(last, "_i", "_launchApp")
  assert_table_has(last._c, "_bundleID", "com.mlb.AtBat")

  Driver.C4MiniApps.last_launch_id = old_last_launch_id
  Driver.C4MiniApps.last_launch_at_ms = old_last_launch_at_ms
  Driver.Companion.app_list = old_app_list
  Driver.Companion.app_list_rows = old_app_rows
end

function tests.mini_app_launch_resolves_friendly_name_from_dynamic_app_list()
  local old_app_list = Driver.Companion.app_list
  local old_app_rows = Driver.Companion.app_list_rows
  Driver.Companion.sent_messages = {}
  Driver.Companion.app_list = {
    ["com.wbd.stream"] = "HBO Max",
  }
  Driver.Companion.app_list_rows = {
    { name = "HBO Max", identifier = "com.wbd.stream" },
  }
  Driver.C4MiniApps.bindings[3101] = {
    name = "Max",
    service_id = "Max",
  }

  ReceivedFromProxy(3101, "SELECT", {})

  local last = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(last, "_i", "_launchApp")
  assert_table_has(last._c, "_bundleID", "com.wbd.stream")
  Driver.Companion.app_list = old_app_list
  Driver.Companion.app_list_rows = old_app_rows
end

function tests.mini_app_launch_resolves_predefined_alias()
  local old_app_list = Driver.Companion.app_list
  local old_app_rows = Driver.Companion.app_list_rows
  Driver.Companion.sent_messages = {}
  Driver.Companion.app_list = {}
  Driver.Companion.app_list_rows = {}
  Driver.C4MiniApps.bindings[3101] = {
    name = "Peacock TV",
    service_id = "Peacock TV",
  }

  ReceivedFromProxy(3101, "SELECT", {})

  local last = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(last, "_i", "_launchApp")
  assert_table_has(last._c, "_bundleID", "com.peacocktv.peacock")
  Driver.Companion.app_list = old_app_list
  Driver.Companion.app_list_rows = old_app_rows
end

function tests.mini_app_launch_from_switcher_set_input()
  local old_c4 = C4
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetBoundConsumerDevices = function(_, device_id, binding_id)
      assert_eq(device_id, 42, "device id")
      assert_eq(binding_id, 5002, "switcher binding")
      return { [9001] = "App Switcher" }
    end,
    GetBoundProviderDevice = function(_, device_id, binding_id)
      if device_id == 9001 and binding_id == 3102 then
        return 9102
      end
      if device_id == 9102 and binding_id == 5001 then
        return 9202
      end
      return nil
    end,
    GetDeviceVariables = function(_, device_id)
      assert_eq(device_id, 9202, "app device id")
      return {
        { name = "APP_NAME", value = "Netflix" },
        { name = "UM_APPLETV", value = "com.netflix.Netflix" },
      }
    end,
  }

  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5002, "SET_INPUT", { INPUT = "3102" })

  local last = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(last, "_i", "_launchApp")
  assert_table_has(last._c, "_bundleID", "com.netflix.Netflix")
  C4 = old_c4
end

function tests.native_apple_tv_driver_list_populates_dropdown()
  local old_c4 = C4
  local property_lists = {}
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetDevices = function(_, _)
      return {
        [42] = { name = "Custom Apple TV", driverFileName = "control4_apple_tv.c4z" },
        [1106] = { name = "Apple TV Office", driverFileName = "/system/drivers/appleTV.c4z" },
        [1107] = { name = "Apple TV Clone", driverFileName = "apple_tv.c4z" },
        [1099] = { name = "Apple TV App Switcher", driverFileName = "control4_apple_tv.c4z" },
        [1109] = { name = "Apple TV Office", driverFileName = "" },
        [1200] = { name = "Roku", driverFileName = "roku.c4z" },
      }
    end,
    UpdatePropertyList = function(_, name, items)
      property_lists[name] = items
    end,
  }

  local items = Driver.C4MiniApps.refresh_native_apple_tv_drivers()

  assert_eq(items[1], "Not Selected", "first native driver item")
  assert_contains(items, "Apple TV Office [1106]", "native Apple TV candidate")
  assert(not property_lists["Native Apple TV Driver"]:match("%[42%]"), "own driver excluded from native list")
  assert(not property_lists["Native Apple TV Driver"]:match("%[1107%]"), "non-exact Apple TV filename excluded")
  assert(not property_lists["Native Apple TV Driver"]:match("%[1099%]"), "custom app switcher excluded")
  assert(not property_lists["Native Apple TV Driver"]:match("%[1109%]"), "Apple TV name without driver filename excluded")
  assert(not property_lists["Native Apple TV Driver"]:match("Roku"), "non Apple TV driver excluded")
  C4 = old_c4
end

function tests.native_apple_tv_driver_refresh_resets_stale_selection()
  local old_c4 = C4
  local old_properties = Properties
  Properties = {
    ["Native Apple TV Driver"] = "Apple TV [1095]",
  }
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetDevices = function(_, _)
      return {
        [1106] = { name = "Apple TV Office", driverFileName = "appleTV.c4z" },
      }
    end,
    UpdatePropertyList = function(_, _, _) end,
  }

  Driver.C4MiniApps.refresh_native_apple_tv_drivers()

  assert_eq(Properties["Native Apple TV Driver"], "Not Selected", "stale native driver selection reset")
  C4 = old_c4
  Properties = old_properties
end

function tests.native_apple_tv_driver_selection_parses_device_id()
  assert_eq(Driver.C4MiniApps.parse_native_driver_selection("Apple TV Office [1106]"), 1106, "bracketed native id")
  assert_eq(Driver.C4MiniApps.parse_native_driver_selection("1106"), 1106, "raw native id")
  assert_eq(Driver.C4MiniApps.parse_native_driver_selection("Not Selected"), nil, "not selected native id")
end

function tests.native_handoff_selects_native_driver_after_mini_app_launch()
  local old_c4 = C4
  local old_properties = Properties
  local old_set_timer = SetTimer
  local old_room_sources = Driver.C4MiniApps.room_sources
  local selections = {}
  Properties = {
    ["After Mini App Launch"] = "Select Native Apple TV Driver",
    ["Native Apple TV Driver"] = "Apple TV Office [1106]",
  }
  Driver.C4MiniApps.room_sources = {
    [260] = 9102,
    [261] = 1234,
  }
  C4 = {
    GetBoundConsumerDevices = function(_, device_id, binding_id)
      assert_eq(device_id, 1106, "native driver id")
      assert_eq(binding_id, 5001, "native media proxy binding")
      return { [1110] = "Apple TV Office Proxy" }
    end,
    SendToDevice = function(_, room_id, command, params)
      selections[#selections + 1] = {
        room_id = room_id,
        command = command,
        deviceid = params.deviceid,
        DEVICE_ID = params.DEVICE_ID,
      }
    end,
  }
  SetTimer = nil

  Driver.C4MiniApps.after_launch_selection(9102)

  assert_eq(#selections, 1, "native handoff selection count")
  assert_eq(selections[1].room_id, 260, "native handoff room")
  assert_eq(selections[1].command, "SELECT_VIDEO_DEVICE", "native handoff command")
  assert_eq(selections[1].deviceid, 1110, "native handoff selects native media proxy")
  assert_eq(selections[1].DEVICE_ID, 1110, "native handoff uppercase native media proxy")
  C4 = old_c4
  Properties = old_properties
  SetTimer = old_set_timer
  Driver.C4MiniApps.room_sources = old_room_sources
end

function tests.native_handoff_sends_nothing_when_no_room_matches_at_fire_time()
  local old_c4 = C4
  local old_properties = Properties
  local old_set_timer = SetTimer
  local old_room_sources = Driver.C4MiniApps.room_sources
  local old_timers = Driver.C4MiniApps.active_handoff_timers
  local selections = {}
  local scheduled = {}
  Properties = {
    ["Native Apple TV Driver"] = "Apple TV Office [1106]",
  }
  Driver.C4MiniApps.room_sources = {
    [260] = 1234,
  }
  Driver.C4MiniApps.active_handoff_timers = {}
  C4 = {
    GetBoundConsumerDevices = function(_, _, binding_id)
      if binding_id == 5001 then
        return { [1110] = "Apple TV Office Proxy" }
      end
      return {}
    end,
    SendToDevice = function(_, room_id, command, params)
      selections[#selections + 1] = { room_id = room_id, command = command, params = params }
    end,
  }
  SetTimer = function(timer_name, _, callback)
    scheduled[timer_name] = callback
  end

  local selected = Driver.C4MiniApps.select_native_apple_tv_after_launch(9102)
  assert_eq(selected, true, "native handoff claims the launch while rooms settle")

  scheduled["AppleTV_native_driver_handoff_9102"]()
  assert_eq(#selections, 0, "native handoff sends no selection without matched room")

  SetTimer = nil
  Driver.C4MiniApps.active_handoff_timers = {}
  assert_eq(Driver.C4MiniApps.select_native_apple_tv_after_launch(9102), false,
    "inline path reports no handoff without a matched room")

  C4 = old_c4
  Properties = old_properties
  SetTimer = old_set_timer
  Driver.C4MiniApps.room_sources = old_room_sources
  Driver.C4MiniApps.active_handoff_timers = old_timers
end

function tests.native_handoff_uses_app_proxy_scoped_timer()
  local old_c4 = C4
  local old_properties = Properties
  local old_set_timer = SetTimer
  local old_room_sources = Driver.C4MiniApps.room_sources
  local old_timers = Driver.C4MiniApps.active_handoff_timers
  local timers = {}
  Properties = {
    ["Native Apple TV Driver"] = "Apple TV Office [1106]",
  }
  Driver.C4MiniApps.room_sources = {
    [260] = 9102,
    [261] = 9102,
  }
  Driver.C4MiniApps.active_handoff_timers = {}
  C4 = {
    GetBoundConsumerDevices = function(_, _, binding_id)
      if binding_id == 5001 then
        return { [1110] = "Apple TV Office Proxy" }
      end
      return {}
    end,
    SendToDevice = function() end,
  }
  SetTimer = function(timer_name, _, _)
    timers[#timers + 1] = timer_name
  end

  local selected = Driver.C4MiniApps.select_native_apple_tv_after_launch(9102)

  assert_eq(selected, true, "native handoff scheduled")
  assert_eq(#timers, 1, "single handoff timer armed")
  assert_contains(timers, "AppleTV_native_driver_handoff_9102", "app proxy handoff timer")
  assert(Driver.C4MiniApps.active_handoff_timers["AppleTV_native_driver_handoff_9102"], "handoff timer tracked")
  C4 = old_c4
  Properties = old_properties
  SetTimer = old_set_timer
  Driver.C4MiniApps.room_sources = old_room_sources
  Driver.C4MiniApps.active_handoff_timers = old_timers
end

function tests.native_handoff_allows_passthrough_intermediate_selection()
  local old_c4 = C4
  local old_properties = Properties
  local old_set_timer = SetTimer
  local old_room_sources = Driver.C4MiniApps.room_sources
  local old_timers = Driver.C4MiniApps.active_handoff_timers
  local scheduled
  local selections = {}
  Properties = {
    ["Native Apple TV Driver"] = "Apple TV Office [1106]",
  }
  Driver.C4MiniApps.room_sources = {
    [260] = 9102,
  }
  Driver.C4MiniApps.active_handoff_timers = {}
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetBoundConsumerDevices = function(_, device_id, binding_id)
      if device_id == 42 and binding_id == 5001 then
        return { [50010] = "Custom Apple TV Proxy" }
      end
      if device_id == 1106 and binding_id == 5001 then
        return { [1110] = "Apple TV Office Proxy" }
      end
      return {}
    end,
    SendToDevice = function(_, room_id, command, params)
      selections[#selections + 1] = {
        room_id = room_id,
        command = command,
        deviceid = params.deviceid,
        DEVICE_ID = params.DEVICE_ID,
      }
    end,
  }
  SetTimer = function(timer_name, _, callback)
    scheduled = { name = timer_name, callback = callback }
  end

  local selected = Driver.C4MiniApps.select_native_apple_tv_after_launch(9102)
  Driver.C4MiniApps.room_sources[260] = 50010
  scheduled.callback()

  assert_eq(selected, true, "native handoff scheduled")
  assert_eq(scheduled.name, "AppleTV_native_driver_handoff_9102", "native handoff timer")
  assert_eq(#selections, 1, "native handoff selection count")
  assert_eq(selections[1].deviceid, 1110, "native handoff target")
  assert_eq(selections[1].DEVICE_ID, 1110, "native handoff uppercase target")
  C4 = old_c4
  Properties = old_properties
  SetTimer = old_set_timer
  Driver.C4MiniApps.room_sources = old_room_sources
  Driver.C4MiniApps.active_handoff_timers = old_timers
end

function tests.native_handoff_survives_room_variable_lag()
  local old_c4 = C4
  local old_properties = Properties
  local old_set_timer = SetTimer
  local old_room_sources = Driver.C4MiniApps.room_sources
  local old_timers = Driver.C4MiniApps.active_handoff_timers
  local selections = {}
  local scheduled = {}
  Properties = {
    ["After Mini App Launch"] = "Select Native Apple TV Driver",
    ["Native Apple TV Driver"] = "Apple TV Office [1106]",
  }
  Driver.C4MiniApps.room_sources = {
    [260] = 1234,
  }
  Driver.C4MiniApps.active_handoff_timers = {}
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetBoundConsumerDevices = function(_, device_id, binding_id)
      if device_id == 42 and binding_id == 5001 then
        return { [50010] = "Main Apple TV Proxy" }
      end
      if device_id == 1106 and binding_id == 5001 then
        return { [1110] = "Apple TV Office Proxy" }
      end
      return {}
    end,
    GetDeviceVariable = function()
      return 1110
    end,
    SendToDevice = function(_, room_id, command, params)
      selections[#selections + 1] = {
        room_id = room_id,
        command = command,
        deviceid = params.deviceid,
      }
    end,
  }
  SetTimer = function(timer_name, _, callback)
    scheduled[timer_name] = callback
  end

  Driver.C4MiniApps.after_launch_selection(9102)

  assert_eq(#selections, 0, "no selection before the handoff timer fires")
  assert_eq(scheduled["AppleTV_reselect_passthrough_9102"], nil, "passthrough reselect not armed")
  assert(scheduled["AppleTV_native_driver_handoff_9102"], "native handoff armed despite no room match")

  Driver.C4MiniApps.room_sources[260] = 9102
  scheduled["AppleTV_native_driver_handoff_9102"]()

  assert_eq(#selections, 1, "native handoff selection count")
  assert_eq(selections[1].room_id, 260, "native handoff room")
  assert_eq(selections[1].deviceid, 1110, "native handoff selects native media proxy")

  C4 = old_c4
  Properties = old_properties
  SetTimer = old_set_timer
  Driver.C4MiniApps.room_sources = old_room_sources
  Driver.C4MiniApps.active_handoff_timers = old_timers
end

function tests.native_handoff_ignores_unrelated_rooms_after_lag()
  local old_c4 = C4
  local old_properties = Properties
  local old_set_timer = SetTimer
  local old_room_sources = Driver.C4MiniApps.room_sources
  local old_timers = Driver.C4MiniApps.active_handoff_timers
  local selections = {}
  local scheduled = {}
  Properties = {
    ["Native Apple TV Driver"] = "Apple TV Office [1106]",
  }
  Driver.C4MiniApps.room_sources = {
    [260] = 1234,
    [261] = 50010,
  }
  Driver.C4MiniApps.active_handoff_timers = {}
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetBoundConsumerDevices = function(_, device_id, binding_id)
      if device_id == 42 and binding_id == 5001 then
        return { [50010] = "Main Apple TV Proxy" }
      end
      if device_id == 1106 and binding_id == 5001 then
        return { [1110] = "Apple TV Office Proxy" }
      end
      return {}
    end,
    GetDeviceVariable = function()
      return 1110
    end,
    SendToDevice = function(_, room_id, _, params)
      selections[#selections + 1] = { room_id = room_id, deviceid = params.deviceid }
    end,
  }
  SetTimer = function(timer_name, _, callback)
    scheduled[timer_name] = callback
  end

  Driver.C4MiniApps.select_native_apple_tv_after_launch(9102)
  Driver.C4MiniApps.room_sources[260] = 9102
  scheduled["AppleTV_native_driver_handoff_9102"]()

  assert_eq(#selections, 1, "only the launching room is selected")
  assert_eq(selections[1].room_id, 260, "native handoff room")

  C4 = old_c4
  Properties = old_properties
  SetTimer = old_set_timer
  Driver.C4MiniApps.room_sources = old_room_sources
  Driver.C4MiniApps.active_handoff_timers = old_timers
end

function tests.native_handoff_falls_back_to_driver_id_when_proxy_does_not_select()
  local old_c4 = C4
  local old_properties = Properties
  local old_set_timer = SetTimer
  local old_room_sources = Driver.C4MiniApps.room_sources
  local old_timers = Driver.C4MiniApps.active_handoff_timers
  local timers = {}
  local selections = {}
  local current_selected = 9102
  Properties = {
    ["Native Apple TV Driver"] = "Apple TV Office [1106]",
  }
  Driver.C4MiniApps.room_sources = {
    [260] = 9102,
  }
  Driver.C4MiniApps.active_handoff_timers = {}
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetBoundConsumerDevices = function(_, device_id, binding_id)
      if device_id == 42 and binding_id == 5001 then
        return { [50010] = "Custom Apple TV Proxy" }
      end
      if device_id == 1106 and binding_id == 5001 then
        return { [1110] = "Apple TV Office Proxy" }
      end
      return {}
    end,
    GetDeviceVariable = function(_, room_id, variable_id)
      assert_eq(room_id, 260, "room id")
      assert_eq(variable_id, 1000, "selected device variable")
      return current_selected
    end,
    SendToDevice = function(_, room_id, command, params)
      selections[#selections + 1] = {
        room_id = room_id,
        command = command,
        deviceid = params.deviceid,
        DEVICE_ID = params.DEVICE_ID,
      }
    end,
  }
  SetTimer = function(timer_name, _, callback)
    timers[timer_name] = callback
  end

  local selected = Driver.C4MiniApps.select_native_apple_tv_after_launch(9102)
  timers["AppleTV_native_driver_handoff_9102"]()
  current_selected = 50010
  timers["AppleTV_verify_native_handoff_260"]()

  assert_eq(selected, true, "native handoff scheduled")
  assert_eq(#selections, 2, "native proxy plus driver fallback")
  assert_eq(selections[1].deviceid, 1110, "first tries native media proxy")
  assert_eq(selections[2].deviceid, 1106, "fallback selects native driver id")
  assert_eq(selections[2].DEVICE_ID, 1106, "fallback uppercase native driver id")
  C4 = old_c4
  Properties = old_properties
  SetTimer = old_set_timer
  Driver.C4MiniApps.room_sources = old_room_sources
  Driver.C4MiniApps.active_handoff_timers = old_timers
end

function tests.direct_mini_app_binding_hands_off_to_native_driver()
  local old_c4 = C4
  local old_properties = Properties
  local old_set_timer = SetTimer
  local old_room_sources = Driver.C4MiniApps.room_sources
  local old_last_launch_id = Driver.C4MiniApps.last_launch_id
  local old_last_launch_at_ms = Driver.C4MiniApps.last_launch_at_ms
  local selections = {}
  Properties = {
    ["After Mini App Launch"] = "Select Native Apple TV Driver",
    ["Native Apple TV Driver"] = "Apple TV Office [1106]",
  }
  Driver.C4MiniApps.room_sources = {
    [260] = 9101,
  }
  Driver.C4MiniApps.last_launch_id = nil
  Driver.C4MiniApps.last_launch_at_ms = nil
  Driver.Companion.sent_messages = {}
  Driver.C4MiniApps.bindings[3101] = {
    name = "Netflix",
    service_id = "com.netflix.Netflix",
  }
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetBoundConsumerDevices = function(_, device_id, binding_id)
      if device_id == 42 and binding_id == 5002 then
        return { [9001] = "App Switcher" }
      end
      if device_id == 1106 and binding_id == 5001 then
        return { [1110] = "Apple TV Office Proxy" }
      end
      return {}
    end,
    GetBoundProviderDevice = function(_, device_id, binding_id)
      if device_id == 9001 and binding_id == 3101 then
        return 9101
      end
      if device_id == 9101 and binding_id == 5001 then
        return 9201
      end
      return nil
    end,
    GetDeviceVariables = function(_, _)
      return {}
    end,
    SendToDevice = function(_, room_id, command, params)
      selections[#selections + 1] = {
        room_id = room_id,
        command = command,
        deviceid = params.deviceid,
        DEVICE_ID = params.DEVICE_ID,
      }
    end,
  }
  SetTimer = nil

  ReceivedFromProxy(3101, "SELECT", {})

  local last = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(last, "_i", "_launchApp")
  assert_table_has(last._c, "_bundleID", "com.netflix.Netflix")
  assert_eq(#selections, 1, "direct binding native handoff selection count")
  assert_eq(selections[1].deviceid, 1110, "direct binding native handoff target")
  assert_eq(selections[1].DEVICE_ID, 1110, "direct binding native handoff uppercase target")
  C4 = old_c4
  Properties = old_properties
  SetTimer = old_set_timer
  Driver.C4MiniApps.room_sources = old_room_sources
  Driver.C4MiniApps.last_launch_id = old_last_launch_id
  Driver.C4MiniApps.last_launch_at_ms = old_last_launch_at_ms
  Driver.C4MiniApps.bindings[3101] = nil
end

function tests.after_mini_app_launch_native_selects_native_driver()
  local old_c4 = C4
  local old_properties = Properties
  local old_set_timer = SetTimer
  local old_room_sources = Driver.C4MiniApps.room_sources
  local selections = {}
  Properties = {
    ["After Mini App Launch"] = "Select Native Apple TV Driver",
    ["Native Apple TV Driver"] = "Apple TV Office [1106]",
  }
  Driver.C4MiniApps.room_sources = {
    [260] = 9102,
  }
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetBoundConsumerDevices = function(_, _, binding_id)
      if binding_id == 5001 then
        return { [1110] = "Apple TV Office Proxy" }
      end
      return {}
    end,
    SendToDevice = function(_, room_id, command, params)
      selections[#selections + 1] = {
        room_id = room_id,
        command = command,
        deviceid = params.deviceid,
        DEVICE_ID = params.DEVICE_ID,
      }
    end,
  }
  SetTimer = nil

  Driver.C4MiniApps.after_launch_selection(9102)

  assert_eq(#selections, 1, "native handoff selection count")
  assert_eq(selections[1].deviceid, 1110, "native handoff target")
  assert_eq(selections[1].DEVICE_ID, 1110, "native handoff uppercase target")
  C4 = old_c4
  Properties = old_properties
  SetTimer = old_set_timer
  Driver.C4MiniApps.room_sources = old_room_sources
end

function tests.after_mini_app_launch_return_selects_this_driver_proxy()
  local old_c4 = C4
  local old_properties = Properties
  local old_set_timer = SetTimer
  local old_room_sources = Driver.C4MiniApps.room_sources
  local selections = {}
  Properties = {
    ["After Mini App Launch"] = "Return To This Driver",
  }
  Driver.C4MiniApps.room_sources = {
    [260] = 9102,
  }
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetBoundConsumerDevices = function(_, _, binding_id)
      if binding_id == 5001 then
        return { [50010] = "Main Apple TV Proxy" }
      end
      return {}
    end,
    SendToDevice = function(_, room_id, command, params)
      selections[#selections + 1] = {
        room_id = room_id,
        command = command,
        deviceid = params.deviceid,
        DEVICE_ID = params.DEVICE_ID,
      }
    end,
  }
  SetTimer = nil

  Driver.C4MiniApps.after_launch_selection(9102)

  assert_eq(#selections, 1, "return to this driver selection count")
  assert_eq(selections[1].deviceid, 50010, "return to main proxy target")
  assert_eq(selections[1].DEVICE_ID, 50010, "return to main proxy uppercase target")
  C4 = old_c4
  Properties = old_properties
  SetTimer = old_set_timer
  Driver.C4MiniApps.room_sources = old_room_sources
end

function tests.mini_app_switcher_resolves_app_id_that_is_friendly_name()
  local old_c4 = C4
  local old_app_list = Driver.Companion.app_list
  local old_app_rows = Driver.Companion.app_list_rows
  C4 = {
    GetDeviceID = function()
      return 42
    end,
    GetBoundConsumerDevices = function(_, device_id, binding_id)
      assert_eq(device_id, 42, "device id")
      assert_eq(binding_id, 5002, "switcher binding")
      return { [9001] = "App Switcher" }
    end,
    GetBoundProviderDevice = function(_, device_id, binding_id)
      if device_id == 9001 and binding_id == 3102 then
        return 9102
      end
      if device_id == 9102 and binding_id == 5001 then
        return 9202
      end
      return nil
    end,
    GetDeviceVariables = function(_, device_id)
      assert_eq(device_id, 9202, "app device id")
      return {
        { name = "APP_NAME", value = "HBO Max" },
        { name = "UM_APPLETV", value = "Max" },
      }
    end,
  }
  Driver.Companion.app_list = {
    ["com.wbd.stream"] = "HBO Max",
  }
  Driver.Companion.app_list_rows = {
    { name = "HBO Max", identifier = "com.wbd.stream" },
  }
  Driver.Companion.sent_messages = {}

  ReceivedFromProxy(5002, "SET_INPUT", { INPUT = "3102" })

  local last = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(last, "_i", "_launchApp")
  assert_table_has(last._c, "_bundleID", "com.wbd.stream")
  C4 = old_c4
  Driver.Companion.app_list = old_app_list
  Driver.Companion.app_list_rows = old_app_rows
end

function tests.opack_int64_encoding()
  local val = Driver.OPACK.int64(2, 1)
  local encoded = Driver.OPACK.encode(val)
  assert_eq(encoded:byte(1), 0x33, "int64 tag")
  assert_eq(encoded:byte(2), 0x01, "low byte 0")
  assert_eq(encoded:byte(3), 0x00, "low byte 1")
  assert_eq(encoded:byte(4), 0x00, "low byte 2")
  assert_eq(encoded:byte(5), 0x00, "low byte 3")
  assert_eq(encoded:byte(6), 0x02, "high byte 0")
  assert_eq(encoded:byte(7), 0x00, "high byte 1")
  assert_eq(encoded:byte(8), 0x00, "high byte 2")
  assert_eq(encoded:byte(9), 0x00, "high byte 3")
  assert_eq(#encoded, 9, "int64 encoded length")
end

function tests.session_start_response_advances_to_session_active()
  local public_key = bytes_range(0, 31)
  local server_public_key = bytes_range(32, 63)
  local encrypted_challenge = "challenge"
  local encrypted_response = "response"
  local credentials = Driver.Credentials.parse(table.concat({
    Driver.Bytes.hex(bytes_range(64, 95)),
    Driver.Bytes.hex(bytes_range(96, 127)),
    Driver.Bytes.hex("ATV-ID"),
    Driver.Bytes.hex("CLIENT-ID"),
  }, ":"))
  local writes = {}
  local states = {}
  local fake_crypto = {
    generate_x25519_keypair = function()
      return { private_key = "private-key", public_key = public_key }
    end,
    pair_verify_response = function() return encrypted_response, "shared-secret" end,
    hkdf_sha512 = function(_, info)
      if info == "ClientEncrypt-main" then return "output-key" end
      if info == "ServerEncrypt-main" then return "input-key" end
      error("unexpected hkdf info")
    end,
    encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
    decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
    random_bytes = function(n)
      assert_eq(n, 4, "session sid random length")
      return "\x78\x56\x34\x12"
    end,
  }
  local client = Driver.CompanionClient.new({
    credentials = credentials,
    crypto = fake_crypto,
    transport = { Write = function(_, data) writes[#writes + 1] = data end },
    on_state = function(s) states[#states + 1] = s end,
  })

  client:connect("127.0.0.1", 49153)
  local response_payload = Driver.OPACK.encode(Driver.OPACK.dict({
    { "_pd", Driver.OPACK.bytes(Driver.TLV8.encode_ordered({
      { 3, server_public_key },
      { 5, encrypted_challenge },
    })) },
  }))
  client:receive(Driver.CompanionFrame.encode(Driver.CompanionFrame.PV_NEXT, response_payload))
  assert_eq(states[3], "PAIR_VERIFY_M3_SENT", "pair verify m3 after m2")

  local ack_payload = Driver.OPACK.encode(Driver.OPACK.dict({
    { "_pd", Driver.OPACK.bytes(Driver.TLV8.encode_ordered({ { 6, string.char(0x04) } })) },
  }))
  client:receive(Driver.CompanionFrame.encode(Driver.CompanionFrame.PV_NEXT, ack_payload))
  local system_info_frame = client.session:try_decode(writes[3])
  local system_info = Driver.OPACK.decode(system_info_frame.payload)
  assert_table_has(system_info, "_i", "_systemInfo")
  client:receive(client.session:encode_frame(Driver.CompanionFrame.E_OPACK, Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({}) },
    { "_x", system_info._x },
  }))))
  local touch_start_frame = client.session:try_decode(writes[4])
  local touch_start = Driver.OPACK.decode(touch_start_frame.payload)
  assert_table_has(touch_start, "_i", "_touchStart")
  client:receive(client.session:encode_frame(Driver.CompanionFrame.E_OPACK, Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({}) },
    { "_x", touch_start._x },
  }))))
  assert_eq(states[5], "SESSION_STARTING", "session starting after sequential startup responses")

  local remote_sid = 0xABCD1234
  local session_response = Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({ { "_sid", remote_sid } }) },
    { "_x", client.session_start_xid },
  }))
  local response_frame = client.session:encode_frame(Driver.CompanionFrame.E_OPACK, session_response)
  client:receive(response_frame)

  assert_eq(states[6], "SESSION_ACTIVE", "session active after _sessionStart response")
  assert_eq(client.session_remote_sid, remote_sid, "remote sid stored")

  local tv_rc_frame = client.session:try_decode(writes[#writes])
  local tv_rc_start = Driver.OPACK.decode(tv_rc_frame.payload)
  assert_table_has(tv_rc_start, "_i", "TVRCSessionStart")
  assert_table_has(tv_rc_start._c, "ProtocolVersionKey", "1.2")

  client:receive(client.session:encode_frame(Driver.CompanionFrame.E_OPACK, Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({}) },
    { "_x", tv_rc_start._x },
  }))))

  local ti_start_frame = client.session:try_decode(writes[#writes])
  local ti_start = Driver.OPACK.decode(ti_start_frame.payload)
  assert_table_has(ti_start, "_i", "_tiStart")

  client:receive(client.session:encode_frame(Driver.CompanionFrame.E_OPACK, Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({}) },
    { "_x", ti_start._x },
  }))))

  local identifiers = {}
  for i = #writes - 3, #writes do
    identifiers[#identifiers + 1] = Driver.OPACK.decode(client.session:try_decode(writes[i]).payload)
  end
  assert_table_has(identifiers[1], "_i", "_interest")
  assert_eq(identifiers[1]._t, 1, "interest is event message")
  assert_eq(identifiers[1]._c._regEvents[1], "_iMC", "media control events")
  assert_eq(identifiers[2]._c._regEvents[1], "SystemStatus", "system status events")
  assert_eq(identifiers[3]._c._regEvents[1], "TVSystemStatus", "tv system status events")
  assert_table_has(identifiers[4], "_i", "FetchAttentionState")
  assert_eq(identifiers[4]._t, 2, "attention state is a request")
end

function tests.reentrant_session_start_response_cannot_regress_active_state()
  local client
  local transport = {
    Write = function(_, frame)
      local decoded = Driver.CompanionFrame.try_decode(frame)
      local request = Driver.OPACK.decode(decoded.payload)
      local pending = client.pending_responses[request._x]
      assert(pending and pending.on_response, "session response registered before write")
      client.pending_responses[request._x] = nil
      pending.on_response({ _x = request._x, _c = { _sid = 12345 } })
    end,
  }
  client = Driver.CompanionClient.new({
    transport = transport,
    crypto = { random_bytes = function() return "\x01\x02\x03\x04" end },
  })
  client.state = "READY"
  client:start_session()
  assert_eq(client.state, "SESSION_ACTIVE", "reentrant response leaves session active")
  assert_eq(client.session_start_xid, nil, "completed session has no pending xid")
  assert_eq(client.session_remote_sid, 12345, "reentrant response stores remote sid")
end

function tests.session_stop_sent_on_close()
  local public_key = bytes_range(0, 31)
  local server_public_key = bytes_range(32, 63)
  local encrypted_challenge = "challenge"
  local encrypted_response = "response"
  local credentials = Driver.Credentials.parse(table.concat({
    Driver.Bytes.hex(bytes_range(64, 95)),
    Driver.Bytes.hex(bytes_range(96, 127)),
    Driver.Bytes.hex("ATV-ID"),
    Driver.Bytes.hex("CLIENT-ID"),
  }, ":"))
  local writes = {}
  local closed = false
  local fake_crypto = {
    generate_x25519_keypair = function()
      return { private_key = "private-key", public_key = public_key }
    end,
    pair_verify_response = function() return encrypted_response, "shared-secret" end,
    hkdf_sha512 = function(_, info)
      if info == "ClientEncrypt-main" then return "output-key" end
      if info == "ServerEncrypt-main" then return "input-key" end
      error("unexpected hkdf info")
    end,
    encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
    decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
    random_bytes = function(n)
      assert_eq(n, 4, "session sid random length")
      return "\x78\x56\x34\x12"
    end,
  }
  local client = Driver.CompanionClient.new({
    credentials = credentials,
    crypto = fake_crypto,
    transport = {
      Write = function(_, data) writes[#writes + 1] = data end,
      close = function() closed = true end,
    },
  })

  client:connect("127.0.0.1", 49153)
  local response_payload = Driver.OPACK.encode(Driver.OPACK.dict({
    { "_pd", Driver.OPACK.bytes(Driver.TLV8.encode_ordered({
      { 3, server_public_key },
      { 5, encrypted_challenge },
    })) },
  }))
  client:receive(Driver.CompanionFrame.encode(Driver.CompanionFrame.PV_NEXT, response_payload))

  local ack_payload = Driver.OPACK.encode(Driver.OPACK.dict({
    { "_pd", Driver.OPACK.bytes(Driver.TLV8.encode_ordered({ { 6, string.char(0x04) } })) },
  }))
  client:receive(Driver.CompanionFrame.encode(Driver.CompanionFrame.PV_NEXT, ack_payload))

  client.session_remote_sid = 0xDEADBEEF
  client.session_local_sid = client.session_local_sid or 0x12345678

  local local_sid = client.session_local_sid
  local cleanup_session = client.session
  local writes_before_close = #writes
  client:close()
  assert(#writes > writes_before_close, "_sessionStop was written before close")
  assert_eq(client.session, nil, "session cleared after close")
  assert_eq(next(client.pending_responses), nil, "pending responses cleared after close")
  assert_eq(#client.pending_commands, 0, "pending commands cleared after close")
  local stop_msg, stop_frame
  local saw_interest, saw_touch_stop, saw_ti_stop = false, false, false
  for i = writes_before_close + 1, #writes do
    local decoded = cleanup_session:try_decode(writes[i])
    local msg = Driver.OPACK.decode(decoded.payload)
    if msg._i == "_interest" then saw_interest = true end
    if msg._i == "_touchStop" then saw_touch_stop = true end
    if msg._i == "_tiStop" then saw_ti_stop = true end
    if msg._i == "_sessionStop" then
      stop_msg = msg
      stop_frame = decoded
    end
  end
  assert(saw_interest, "_interest deregistration was written before close")
  assert(saw_touch_stop, "_touchStop was written before close")
  assert(saw_ti_stop, "_tiStop was written before close")
  assert(stop_msg, "_sessionStop was written before close")
  local payload = stop_frame.payload
  assert(payload:find("\x33", 1, true) ~= nil, "_sessionStop payload contains 0x33 int64 tag")
  local sid_pos = payload:find("\x33", 1, true)
  local low0  = payload:byte(sid_pos + 1)
  local low1  = payload:byte(sid_pos + 2)
  local low2  = payload:byte(sid_pos + 3)
  local low3  = payload:byte(sid_pos + 4)
  local reconstructed_low32 = low0 + low1 * 0x100 + low2 * 0x10000 + low3 * 0x1000000
  assert_eq(reconstructed_low32, local_sid, "_sessionStop sid low32 bytes match local_sid")
  local high0 = payload:byte(sid_pos + 5)
  local high1 = payload:byte(sid_pos + 6)
  local high2 = payload:byte(sid_pos + 7)
  local high3 = payload:byte(sid_pos + 8)
  local reconstructed_high32 = high0 + high1 * 0x100 + high2 * 0x10000 + high3 * 0x1000000
  assert_eq(reconstructed_high32, 0xDEADBEEF, "_sessionStop sid high32 bytes match remote_sid")
  assert_eq(closed, true, "transport closed")
end

function tests.remote_passthrough()
  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5001, "UP", {})

  local last = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_table_has(last, "_i", "_hidC")
  assert_table_has(last._c, "_hidC", 1)
  assert_table_has(last._c, "_hBtS", 2)
end

function tests.remote_passthrough_supports_doubletap_and_hold_actions()
  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5001, "SELECT", { ACTION = "doubletap" })
  assert_eq(#Driver.Companion.sent_messages, 4, "doubletap sends four HID frames")
  assert_eq(Driver.Companion.sent_messages[1]._c._hBtS, 1, "doubletap press 1")
  assert_eq(Driver.Companion.sent_messages[2]._c._hBtS, 2, "doubletap release 1")
  assert_eq(Driver.Companion.sent_messages[3]._c._hBtS, 1, "doubletap press 2")
  assert_eq(Driver.Companion.sent_messages[4]._c._hBtS, 2, "doubletap release 2")

  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5001, "START_UP", {})
  ReceivedFromProxy(5001, "STOP_UP", {})
  assert_eq(#Driver.Companion.sent_messages, 2, "start/stop sends press and release")
  assert_eq(Driver.Companion.sent_messages[1]._c._hBtS, 1, "start press")
  assert_eq(Driver.Companion.sent_messages[2]._c._hBtS, 2, "stop release")
end

function tests.remote_passthrough_uses_configurable_button_mapping()
  local old_properties = Properties
  Properties = {
    ["CANCEL Button"] = "Menu",
    ["INFO Button"] = "Home",
  }

  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5002, "PASSTHROUGH", {
    PASSTHROUGH_COMMAND = "CANCEL",
    BEGIN = "1",
  })
  ReceivedFromProxy(5002, "PASSTHROUGH", {
    PASSTHROUGH_COMMAND = "END_CANCEL",
    DURATION = "11",
  })
  assert_eq(#Driver.Companion.sent_messages, 2, "cancel maps to menu press/release")
  assert_eq(Driver.Companion.sent_messages[1]._c._hidC, 5, "cancel menu hid")
  assert_eq(Driver.Companion.sent_messages[1]._c._hBtS, 1, "cancel menu press")
  assert_eq(Driver.Companion.sent_messages[2]._c._hBtS, 2, "cancel menu release")

  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5001, "INFO", {})
  assert_eq(Driver.Companion.sent_messages[1]._c._hidC, 7, "info home hid")

  Properties = old_properties
end

function tests.prev_button_goes_back_unless_remapped()
  local old_properties = Properties
  local function pressed()
    Driver.Companion.sent_messages = {}
    ReceivedFromProxy(5001, "RECALL", { ROOM_ID = "10" })
    return Driver.Companion.sent_messages
  end

  Properties = {}
  local sent = pressed()
  assert_eq(#sent, 2, "prev sends a tap")
  assert_eq(sent[1]._c._hidC, 5, "prev defaults to back")
  assert_eq(sent[1]._c._hBtS, 1, "prev press")
  assert_eq(sent[2]._c._hBtS, 2, "prev release")

  Properties = { ["PREV Button"] = "Home" }
  assert_eq(pressed()[1]._c._hidC, 7, "prev remapped to home")

  Properties = { ["PREV Button"] = "Do Nothing" }
  assert_eq(#pressed(), 0, "prev can be turned off")

  Properties = old_properties
end

function tests.record_and_dvr_do_nothing_until_mapped()
  local old_properties = Properties
  for command, property in pairs({ RECORD = "RECORD Button", PVR = "DVR Button" }) do
    Properties = {}
    Driver.Companion.sent_messages = {}
    ReceivedFromProxy(5001, command, {})
    assert_eq(#Driver.Companion.sent_messages, 0, command .. " does nothing by default")
    Properties = { [property] = "Home" }
    ReceivedFromProxy(5001, command, {})
    assert_eq(Driver.Companion.sent_messages[1]._c._hidC, 7, command .. " remapped to home")
  end
  Properties = old_properties
end

function tests.transport_channel_and_page_buttons_send_hid_commands()
  local cases = {
    SCAN_REV = 3, SKIP_REV = 3, SCAN_FWD = 4, SKIP_FWD = 4,
    PULSE_CH_UP = 15, PULSE_CH_DOWN = 16, PAGE_UP = 18, PAGE_DOWN = 19,
  }
  for command, hid in pairs(cases) do
    Driver.Companion.sent_messages = {}
    ReceivedFromProxy(5001, command, { ROOM_ID = "10" })
    assert_eq(#Driver.Companion.sent_messages, 2, command .. " sends a tap")
    assert_eq(Driver.Companion.sent_messages[1]._c._hidC, hid, command .. " hid")
  end

  for command, hid in pairs({ SCAN_REV = 3, SCAN_FWD = 4, CH_UP = 15, CH_DOWN = 16 }) do
    Driver.Companion.sent_messages = {}
    ReceivedFromProxy(5001, "START_" .. command, {})
    assert_eq(#Driver.Companion.sent_messages, 1, command .. " stays down while held")
    ReceivedFromProxy(5001, "STOP_" .. command, {})
    assert_eq(#Driver.Companion.sent_messages, 2, command .. " released")
    assert_eq(Driver.Companion.sent_messages[1]._c._hidC, hid, command .. " held hid")
    assert_eq(Driver.Companion.sent_messages[2]._c._hBtS, 2, command .. " release state")
  end
end

function tests.play_pause_and_stop_do_not_toggle()
  for command, code in pairs({ PLAY = 1, PAUSE = 2, STOP = 2 }) do
    Driver.Companion.sent_messages = {}
    ReceivedFromProxy(5001, command, { BEGIN = "1" })
    ReceivedFromProxy(5001, "END_" .. command, { DURATION = "200" })
    assert_eq(#Driver.Companion.sent_messages, 1, command .. " is sent once per press")
    assert_table_has(Driver.Companion.sent_messages[1], "_i", "_mcc")
    assert_eq(Driver.Companion.sent_messages[1]._c._mcc, code, command .. " code")
  end

  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5001, "PLAY_PAUSE", {})
  assert_eq(Driver.Companion.sent_messages[1]._c._hidC, 14, "play/pause still toggles")
end

function tests.play_releases_a_held_button_first()
  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5001, "START_SCAN_FWD", {})
  ReceivedFromProxy(5001, "PLAY", { BEGIN = "1" })
  ReceivedFromProxy(5001, "STOP_SCAN_FWD", {})
  local sent = Driver.Companion.sent_messages
  assert_eq(#sent, 3, "press, release, play, and no second release")
  assert_eq(sent[2]._c._hidC, 4, "fast forward released")
  assert_eq(sent[2]._c._hBtS, 2, "release state")
  assert_eq(sent[3]._c._mcc, 1, "then play")
end

function tests.remote_passthrough_uses_power_off_mapping()
  local old_properties = Properties
  local old_monitor_enabled = Driver.AirPlay.monitor_enabled
  local old_client = Driver.AirPlay.control_client
  local old_state = Driver.AirPlay.monitor_state
  local old_last_power_off_hid = Driver.C4MiniApps.last_power_off_hid
  local old_last_power_off_at_ms = Driver.C4MiniApps.last_power_off_at_ms

  local function assert_power_off_mapping(value, expected_hid, label)
    Properties = { ["On Power Off"] = value }
    Driver.Companion.sent_messages = {}
    Driver.AirPlay.monitor_enabled = true
    Driver.AirPlay.control_client = nil
    Driver.C4MiniApps.last_power_off_hid = nil
    Driver.C4MiniApps.last_power_off_at_ms = nil

    ReceivedFromProxy(5001, "OFF", {})

    if expected_hid then
      assert_eq(#Driver.Companion.sent_messages, 2, label .. " sends a tap")
      assert_eq(Driver.Companion.sent_messages[1]._c._hidC, expected_hid, label .. " hid")
    else
      assert_eq(#Driver.Companion.sent_messages, 0, label .. " sends no hid")
    end
    assert_eq(Driver.AirPlay.monitor_enabled, false, label .. " stops monitor")
    assert_eq(Driver.AirPlay.monitor_state, "STOPPED", label .. " monitor stopped state")
  end

  assert_power_off_mapping("Do Nothing", nil, "power off do nothing")
  assert_power_off_mapping("Home", 7, "power off home")
  assert_power_off_mapping("Back", 5, "power off back")
  assert_power_off_mapping("Menu", 5, "power off menu")

  Properties = old_properties
  Driver.AirPlay.monitor_enabled = old_monitor_enabled
  Driver.AirPlay.control_client = old_client
  Driver.AirPlay.monitor_state = old_state
  Driver.C4MiniApps.last_power_off_hid = old_last_power_off_hid
  Driver.C4MiniApps.last_power_off_at_ms = old_last_power_off_at_ms
end

function tests.remote_passthrough_debounces_duplicate_power_off_from_proxies()
  local old_properties = Properties
  local old_now_ms = Driver.C4MiniApps.now_ms
  local old_last_power_off_hid = Driver.C4MiniApps.last_power_off_hid
  local old_last_power_off_at_ms = Driver.C4MiniApps.last_power_off_at_ms

  Properties = { ["On Power Off"] = "Home" }
  Driver.C4MiniApps.now_ms = function() return 123000 end
  Driver.C4MiniApps.last_power_off_hid = nil
  Driver.C4MiniApps.last_power_off_at_ms = nil
  Driver.Companion.sent_messages = {}

  ReceivedFromProxy(5001, "OFF", {})
  ReceivedFromProxy(5002, "OFF", {})

  assert_eq(#Driver.Companion.sent_messages, 2, "duplicate proxy off sends one tap")
  assert_eq(Driver.Companion.sent_messages[1]._c._hidC, 7, "home press hid")
  assert_eq(Driver.Companion.sent_messages[2]._c._hidC, 7, "home release hid")

  Properties = old_properties
  Driver.C4MiniApps.now_ms = old_now_ms
  Driver.C4MiniApps.last_power_off_hid = old_last_power_off_hid
  Driver.C4MiniApps.last_power_off_at_ms = old_last_power_off_at_ms
end

function tests.opack_double_matches_ieee754()
  local OPACK, Bytes = Driver.OPACK, Driver.Bytes
  for value, hex in pairs({ [15] = "360000000000002e40", [-15] = "360000000000002ec0", [0.1] = "369a9999999999b93f" }) do
    local encoded = OPACK.encode(OPACK.double(value))
    assert_eq(Bytes.hex(encoded), hex, value .. " encoded")
    assert_eq(OPACK.decode(encoded), value, value .. " decoded")
  end
end

function tests.skip_and_seek_use_the_apps_controls_when_offered()
  local C4Driver, Companion = Driver.C4Driver, Driver.Companion
  local old_properties, old_now, old_flags = Properties, C4Driver.now_ms, Companion.media_flags
  local now = 1000000
  C4Driver.now_ms = function() return now end
  Properties = {}
  local function flags(value)
    C4Driver.handle_companion_message({ _i = "_iMC", _t = 1, _c = { _mcF = value } })
  end
  local function sent(...)
    Companion.sent_messages = {}
    for _, command in ipairs({ ... }) do
      if type(command) == "number" then now = now + command else ReceivedFromProxy(5001, command, {}) end
    end
    local out = {}
    for _, message in ipairs(Companion.sent_messages) do
      local c = message._c
      out[#out + 1] = c._hidC and (c._hidC .. ":" .. c._hBtS) or
        ("mcc" .. c._mcc .. (c._skpS and "=" .. c._skpS.value or ""))
    end
    return table.concat(out, " ")
  end

  flags(0x0103)
  assert_eq(sent("SKIP_FWD"), "4:1 4:2", "no skip control presses right")
  assert_eq(sent("START_SCAN_REV", 900, "STOP_SCAN_REV"), "3:1 3:2", "no rewind control holds left")

  flags(0x0633)
  assert_eq(sent("SKIP_FWD"), "mcc7=15", "skips 15 seconds by default")
  Properties = { ["Skip Time"] = "30" }
  assert_eq(sent("SKIP_REV"), "mcc7=-30", "back, by the time set")
  assert_eq(sent("SCAN_FWD"), "mcc7=30", "a tap of fast forward skips")
  assert_eq(sent("START_SCAN_FWD", 900, "STOP_SCAN_FWD"), "mcc8 mcc9", "held fast forward")
  assert_eq(sent("START_SCAN_REV", 900, "STOP_SCAN_REV"), "mcc10 mcc11", "held rewind")
  assert_eq(sent("START_SCAN_FWD", 100, "STOP_SCAN_FWD"), "mcc8 mcc9 mcc7=30", "a quick press skips")
  assert_eq(sent("START_SCAN_FWD", 900, "PLAY", "STOP_SCAN_FWD"), "mcc8 mcc9 mcc1", "play ends fast forward")

  Companion.sent_messages = {}
  ReceivedFromProxy(5001, "START_SCAN_FWD", {})
  flags(0)
  now = now + 900
  ReceivedFromProxy(5001, "STOP_SCAN_FWD", {})
  assert_eq(Companion.sent_messages[2]._c._mcc, 9, "released even if the app stops offering it")
  flags(0x0633)
  assert_eq(sent("RIGHT"), "4:1 4:2", "the arrows are never remapped")
  Properties = { ["Skip Time"] = "0" }
  assert_eq(sent("SKIP_FWD"), "4:1 4:2", "0 keeps the arrow press")

  Properties = { ["Custom Button 1"] = "Next Track" }
  assert_eq(sent("CUSTOM_1"), "mcc3", "next track")
  Companion.sent_messages = {}
  ExecuteCommand("Previous Track", {})
  assert_eq(#Companion.sent_messages, 1, "previous track is sent once")
  assert_eq(Companion.sent_messages[1]._c._mcc, 4, "previous track")
  Properties, C4Driver.now_ms, Companion.media_flags = old_properties, old_now, old_flags
end

function tests.color_custom_exit_and_play_toggle_use_control4_names()
  local old_properties = Properties
  local function press(command, properties)
    Properties = properties or {}
    Driver.Companion.sent_messages = {}
    ReceivedFromProxy(5001, command, { BEGIN = "1" })
    ReceivedFromProxy(5001, "END_" .. command, { DURATION = "80" })
    local sent = {}
    for _, message in ipairs(Driver.Companion.sent_messages) do
      sent[#sent + 1] = message._c._hidC .. ":" .. message._c._hBtS
    end
    return table.concat(sent, " ")
  end
  for command, property in pairs({ PROGRAM_A = "Red Button", PROGRAM_B = "Green Button",
    PROGRAM_C = "Yellow Button", PROGRAM_D = "Blue Button", CUSTOM_1 = "Custom Button 1",
    CUSTOM_2 = "Custom Button 2", CUSTOM_3 = "Custom Button 3" }) do
    assert_eq(press(command), "", command .. " does nothing by default")
    assert_eq(press(command, { [property] = "Select" }), "6:1 6:2", command .. " follows " .. property)
  end
  assert_eq(press("CUSTOM_1", { ["Custom Button 1"] = "App Switcher" }), "7:1 7:2 7:1 7:2", "double Home")
  local hold, held = Driver.C4Driver.button_hold, nil
  Driver.C4Driver.button_hold = function(hid) held = hid end
  press("CUSTOM_1", { ["Custom Button 1"] = "Control Center" })
  Driver.C4Driver.button_hold = hold
  assert_eq(held, "HOME", "Control Center holds Home")
  assert_eq(press("EXIT"), "5:1 5:2", "exit is back")
  assert_eq(press("PLAY_TOGGLE"), "14:1 14:2", "play toggle")
  Properties = old_properties
end

function tests.remote_passthrough_uses_color_button_mappings()
  local old_properties = Properties
  local cases = {
    { command = "RED", property = "Red Button", value = "TV/Home", hid = 7 },
    { command = "GREEN", property = "Green Button", value = "Menu", hid = 5 },
    { command = "YELLOW", property = "Yellow Button", value = "Play/Pause", hid = 14 },
    { command = "BLUE", property = "Blue Button", value = "Select", hid = 6 },
    { command = "RED", property = "Red Button", value = "Up", hid = 1 },
    { command = "GREEN", property = "Green Button", value = "Down", hid = 2 },
    { command = "YELLOW", property = "Yellow Button", value = "Left", hid = 3 },
    { command = "BLUE", property = "Blue Button", value = "Right", hid = 4 },
  }

  for _, case in ipairs(cases) do
    Properties = { [case.property] = case.value }
    Driver.Companion.sent_messages = {}
    ReceivedFromProxy(5001, case.command, {})
    assert_eq(#Driver.Companion.sent_messages, 2, case.property .. " " .. case.value .. " sends a tap")
    assert_eq(Driver.Companion.sent_messages[1]._c._hidC, case.hid, case.property .. " " .. case.value .. " hid")
  end

  Properties = {}
  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5001, "RED", {})
  assert_eq(#Driver.Companion.sent_messages, 0, "red defaults to do nothing")

  Properties = { ["Blue Button"] = "Right" }
  Driver.Companion.sent_messages = {}
  ReceivedFromProxy(5002, "PASSTHROUGH", {
    PASSTHROUGH_COMMAND = "BLUE",
  })
  assert_eq(#Driver.Companion.sent_messages, 2, "blue passthrough sends a tap")
  assert_eq(Driver.Companion.sent_messages[1]._c._hidC, 4, "blue passthrough right hid")

  Properties = old_properties
end

function tests.app_list_current_app_and_now_playing_are_published()
  local old_c4 = C4
  local old_properties = Properties
  C4 = nil
  Properties = {}
  Driver._test_storage = {}
  Driver.Companion.app_list = {}
  Driver.Companion.app_list_rows = {}

  Driver.C4Driver.handle_companion_message({
    _i = "FetchLaunchableApplicationsEvent",
    _t = 3,
    _c = {
      ["com.netflix.Netflix"] = "Netflix",
      ["com.apple.TVWatchList"] = "Apple TV",
    },
  })
  assert_eq(Driver.Companion.app_list["com.netflix.Netflix"], "Netflix", "stored app list bundle")
  assert_eq(Driver._test_storage.app_list["com.netflix.Netflix"], "Netflix", "persisted app list")

  Driver.C4Driver.launch_app("com.netflix.Netflix")
  assert_eq(Properties["Current App"], nil, "launch does not publish Current App until confirmed")
  Driver.C4Driver.confirm_launch("com.netflix.Netflix", "ack")
  assert_eq(Properties["Current App"], "Netflix | com.netflix.Netflix", "confirmed launch publishes app-list name")

  Driver.C4Driver.handle_companion_message({
    _i = "NowPlaying",
    _t = 1,
    _c = {
      title = "Episode One",
      artist = "A Show",
      album = "Season 1",
    },
  })
  assert_eq(Properties["Now Playing"], "Episode One - A Show - Season 1", "now playing property")

  Driver.C4Driver.handle_companion_message({
    _i = "_iMC",
    _t = 1,
    _c = {
      name = "Office",
    },
  })
  assert_eq(Properties["Now Playing"], "Episode One - A Show - Season 1", "generic Companion name does not replace now playing")

  Driver.C4Driver.handle_airplay_mrp_update({
    app_bundle = "com.apple.TVWatchList",
    app_name = "Apple TV",
  })
  assert_eq(Properties["Current App"], "Apple TV | com.apple.TVWatchList", "MRP app-only update changes current app")
  assert_eq(Properties["Now Playing"], "", "MRP app-only update clears stale now playing")

  local client = Driver.PB.field_string(2, "com.att.tv") .. Driver.PB.field_string(7, "DIRECTV")
  local path = Driver.PB.field_message(2, client)
  local now_playing = Driver.PB.field_string(2, "Channel 12") .. Driver.PB.field_string(9, "Live TV")
  local state = Driver.PB.field_message(1, now_playing) ..
    Driver.PB.field_varint(6, 1) ..
    Driver.PB.field_message(9, path)
  local message = Driver.PB.field_varint(1, 4) ..
    Driver.PB.field_string(2, "state-id") ..
    Driver.PB.field_varint(4, 0) ..
    Driver.PB.field_message(9, state)
  Driver.C4Driver.handle_airplay_mrp_update(Driver.PB.extract_protocol_update(message))
  assert_eq(Properties["Current App"], "DIRECTV | com.att.tv", "MRP state updates current app")
  assert_eq(Properties["Now Playing"], "Live TV - Channel 12", "MRP state updates now playing")

  local youtube_client = Driver.PB.field_string(2, "com.google.ios.youtube")
  local youtube_path = Driver.PB.field_message(2, youtube_client)
  local queue_metadata = Driver.PB.field_string(1, "Last Week Tonight") ..
    Driver.PB.field_string(7, "LastWeekTonight")
  local queue_item = Driver.PB.field_string(1, "queue-item-id") ..
    Driver.PB.field_message(2, queue_metadata)
  local queue = Driver.PB.field_varint(1, 0) ..
    Driver.PB.field_message(2, queue_item)
  local queue_state = Driver.PB.field_message(3, queue) ..
    Driver.PB.field_message(9, youtube_path)
  local queue_header = Driver.PB.field_varint(1, 4) ..
    Driver.PB.field_string(2, "queue-state-id") .. Driver.PB.field_varint(4, 0)
  local decoded = Driver.PB.extract_protocol_update(queue_header .. Driver.PB.field_message(9, queue_state))
  assert_eq(decoded.title, "Last Week Tonight")
  assert_eq(decoded.artist, "LastWeekTonight")
  Driver.C4Driver.handle_airplay_mrp_update(decoded)
  assert_eq(Properties["Now Playing"], "Live TV - Channel 12", "unselected queue cannot interrupt playback")
  Driver.C4Driver.handle_airplay_mrp_update(Driver.PB.extract_protocol_update(
    queue_header .. Driver.PB.field_message(9, queue_state .. Driver.PB.field_varint(6, 1))))
  assert_eq(Properties["Current App"], "com.google.ios.youtube", "MRP queue state updates YouTube app")
  assert_eq(Properties["Now Playing"], "Last Week Tonight - LastWeekTonight", "MRP queue metadata updates now playing")

  C4 = old_c4
  Properties = old_properties
end

local function mrp_state_message(state)
  local PB = Driver.PB
  return PB.field_varint(1, 4) .. PB.field_varint(4, 0) .. PB.field_message(9, state)
end

function tests.mrp_state_reads_times_artwork_and_the_playing_item()
  local PB, B = Driver.PB, Driver.Bytes
  local function double(field, hex) return PB.key(field, 1) .. B.from_hex(hex) end
  local function float(field, hex) return PB.key(field, 5) .. B.from_hex(hex) end
  local queued = PB.field_string(1, "next") .. PB.field_message(2, PB.field_string(1, "Up Next"))
  local playing = PB.field_string(1, "item-7") .. PB.field_message(2, table.concat({
    PB.field_string(1, "Pilot"),
    PB.field_varint(27, 1),
    double(14, "0000000000209c40"),
    double(35, "0000000000404540"),
    float(39, "0000803f"),
    PB.field_string(63, "A Show"),
    PB.field_varint(64, 2),
    PB.field_string(80, "https://is1.mzstatic.com/image/thumb/x/{w}x{h}{c}.{f}"),
  }))
  local queue = PB.field_varint(1, 0) .. PB.field_message(2, queued) .. PB.field_message(2, playing)
  local update = PB.extract_protocol_update(mrp_state_message(PB.field_message(3, queue) .. PB.field_varint(6, 1)))
  assert_eq(update.title, "Pilot", "isCurrentlyPlaying beats location")
  assert_eq(update.item_id, "item-7", "item id")
  assert_eq(update.series, "A Show", "series")
  assert_eq(update.duration, 1800, "duration")
  assert_eq(update.elapsed, 42.5, "elapsed")
  assert_eq(update.rate, 1, "rate")
  assert_eq(update.media_type, 2, "media type")
  assert_eq(update.playback_state, 1, "playback state")
  assert_eq(update.artwork_url, "https://is1.mzstatic.com/image/thumb/x/600x600bb.jpg", "artwork template filled")

  local info = PB.field_string(9, "Song") .. double(3, "0000000000209c40") .. double(4, "0000000000404540")
  update = PB.extract_protocol_update(mrp_state_message(PB.field_message(1, info)))
  assert_eq(update.duration, 1800, "NowPlayingInfo duration")
  assert_eq(update.elapsed, 42.5, "NowPlayingInfo elapsed")

  local patch_item = PB.field_string(1, "item-7") ..
    PB.field_message(2, PB.field_string(70, "https://example.com/art.jpg"))
  local patch = PB.field_varint(1, 56) .. PB.field_message(60, PB.field_message(1, patch_item))
  update = PB.extract_protocol_update(patch)
  assert_eq(update.partial, true, "content item update is a patch")
  assert_eq(update.item_id, "item-7", "patch item id")
  assert_eq(update.artwork_url, "https://example.com/art.jpg", "artworkURL fallback")
  assert_eq(update.title, nil, "patch without a title")
  assert_eq(PB.artwork_url("file:///private/art.png"), nil, "non-http artwork is ignored")
end

function tests.mrp_now_playing_reaches_the_media_player_proxy()
  local old_c4, old_properties = C4, Properties
  local sent, events = {}, {}
  C4 = {
    SendToProxy = function(_, binding, command, params) sent[#sent + 1] = { binding, command, params } end,
    FireEvent = function(_, name) events[#events + 1] = name end,
  }
  Properties = {}
  local Companion, C4Driver = Driver.Companion, Driver.C4Driver
  local saved = { Companion.now_playing, Companion.current_app, Companion.playback_state,
    Companion.proxy_play_state, Companion.media_info_key, Companion.announced_item }
  Companion.now_playing, Companion.current_app = {}, { identifier = "com.apple.TVWatchList", name = "Apple TV" }
  Companion.playback_state, Companion.proxy_play_state = nil, nil
  Companion.media_info_key, Companion.announced_item = nil, nil

  local ok, err = pcall(function()
    C4Driver.handle_airplay_mrp_update({ title = "Pilot", series = "A Show", item_id = "item-7",
      artwork_url = "https://example.com/a.jpg", playback_state = 1 })
    assert_eq(sent[1][1], 5001, "media player proxy")
    assert_eq(sent[1][2], "UPDATE_MEDIA_INFO", "media info sent")
    assert_eq(sent[1][3].TITLE, "Pilot", "title")
    assert_eq(sent[1][3].ARTIST, "A Show", "series stands in for artist")
    assert_eq(sent[1][3].GENRE, "Apple TV", "app as genre")
    assert_eq(sent[1][3].IMAGEURL, "https://example.com/a.jpg", "artwork")
    assert_eq(sent[2][2], "PLAY", "play state")
    assert_eq(Properties["Play State"], "Playing", "Play State property")
    assert_eq(table.concat(events, ","), "Now Playing Changed,Playback Started", "events")

    C4Driver.handle_airplay_mrp_update({ title = "Pilot", series = "A Show", item_id = "item-7" })
    assert_eq(#sent, 2, "same item without artwork keeps it and sends nothing")

    C4Driver.handle_airplay_mrp_update({ partial = true, item_id = "other", artwork_url = "https://x/y.jpg" })
    assert_eq(#sent, 2, "patch for another item is ignored")

    C4Driver.handle_airplay_mrp_update({ playback_state = 4 })
    assert_eq(sent[3][2], "PAUSE", "interrupted reads as paused")
    C4Driver.handle_airplay_mrp_update({ playback_state = 2 })
    assert_eq(#sent, 3, "paused after interrupted sends nothing new")
    C4Driver.handle_airplay_mrp_update({ playback_state = 0 })
    assert_eq(Properties["Play State"], "Paused", "unknown state is ignored")

    C4Driver.handle_airplay_mrp_update({ playback_state = 3 })
    assert_eq(sent[4][2], "STOP", "stop")
    assert_eq(sent[5][2], "UPDATE_MEDIA_INFO", "stop clears media info")
    assert_eq(sent[5][3].TITLE, "", "cleared title")
    assert_eq(sent[5][3].IMAGEURL, "", "cleared artwork")
    assert_eq(Properties["Now Playing"], "Pilot", "property keeps the last title")

    C4Driver.handle_airplay_mrp_update({ playback_state = 1 })
    assert_eq(sent[7][3].TITLE, "Pilot", "resume republishes media info")
    assert_eq(events[#events], "Playback Started", "resume fires Playback Started")
    local announced = 0
    for _, name in ipairs(events) do
      if name == "Now Playing Changed" then announced = announced + 1 end
    end
    assert_eq(announced, 1, "resuming the same item is not a new item")

    C4Driver.handle_airplay_mrp_update({ title = "Song" })
    assert_eq(sent[#sent][3].IMAGEURL, "controller://driver/control4_apple_tv/icons/device/experience_512.png",
      "no artwork falls back to the driver icon")
  end)

  Companion.now_playing, Companion.current_app, Companion.playback_state = saved[1], saved[2], saved[3]
  Companion.proxy_play_state, Companion.media_info_key, Companion.announced_item = saved[4], saved[5], saved[6]
  C4, Properties = old_c4, old_properties
  if not ok then error(err, 0) end
end

local function with_driver_c4(body)
  local old_c4, old_properties, old_set_timer = C4, Properties, SetTimer
  local Companion, C4Driver = Driver.Companion, Driver.C4Driver
  local saved = { Companion.attention_state, Companion.held_button, Companion.current_app,
    Companion.announced_app, Companion.session_connected, Companion.proxy_play_state }
  local saved_variables, saved_added = C4Driver.variables, C4Driver.variables_added
  local env = { events = {}, variables = {}, timers = {} }
  C4 = {
    FireEvent = function(_, name) env.events[#env.events + 1] = name end,
    AddVariable = function(_, name, value, var_type) env.variables[name] = { value, var_type } end,
    SetVariable = function(_, name, value) env.variables[name][1] = value end,
    SendToProxy = function() end,
  }
  SetTimer = function(name, delay, callback) env.timers[name] = { delay, callback } end
  Properties = {}
  Companion.attention_state, Companion.held_button, Companion.current_app = nil, nil, nil
  Companion.announced_app, Companion.session_connected, Companion.proxy_play_state = nil, nil, nil
  C4Driver.variables, C4Driver.variables_added = {}, false
  local ok, err = pcall(body, env)
  Companion.attention_state, Companion.held_button, Companion.current_app = saved[1], saved[2], saved[3]
  Companion.announced_app, Companion.session_connected, Companion.proxy_play_state = saved[4], saved[5], saved[6]
  C4Driver.variables, C4Driver.variables_added = saved_variables, saved_added
  C4, Properties, SetTimer = old_c4, old_properties, old_set_timer
  if not ok then error(err, 0) end
end

function tests.attention_state_drives_display_state_power_and_events()
  with_driver_c4(function(env)
    local C4Driver = Driver.C4Driver
    C4Driver.add_variables()
    assert_eq(env.variables.POWERED_ON[2], "BOOL", "power variable type")
    local function report(id, state)
      C4Driver.handle_companion_message({ _i = id, _t = 1, _c = { state = state } })
    end

    report("FetchAttentionState", 1)
    assert_eq(Properties["Display State"], "Asleep", "first report sets the state")
    assert_eq(env.variables.POWERED_ON[1], "0", "asleep is off")
    assert_eq(#env.events, 0, "first report after load fires nothing")

    report("TVSystemStatus", 3)
    assert_eq(Properties["Display State"], "Awake", "awake")
    assert_eq(env.variables.POWERED_ON[1], "1", "awake is on")
    assert_eq(env.events[1], "Powered On", "wake fires Powered On")

    report("SystemStatus", 2)
    assert_eq(env.variables.DISPLAY_STATE[1], "Screensaver", "screensaver variable")
    assert_eq(env.events[2], "Screensaver Started", "screensaver event")
    report("SystemStatus", 2)
    assert_eq(#env.events, 2, "a repeated state fires nothing")

    report("SystemStatus", 4)
    assert_eq(env.events[3], "Home Screen Shown", "home screen event")
    report("SystemStatus", 1)
    assert_eq(env.events[4], "Powered Off", "sleep fires Powered Off")
    report("SystemStatus", 9)
    assert_eq(Properties["Display State"], "Asleep", "unknown states are ignored")

    C4Driver.note_companion_session("SESSION_ACTIVE")
    assert_eq(env.variables.CONNECTED[1], "1", "connected variable")
    assert_eq(env.events[5], "Apple TV Connected", "connected event")
    C4Driver.note_companion_session("DISCONNECTED")
    assert_eq(env.events[6], "Apple TV Disconnected", "disconnected event")
    assert_eq(Driver.Companion.attention_state, 1, "display state survives a disconnect")
  end)
end

function tests.app_changed_fires_after_the_first_app_and_sets_variables()
  with_driver_c4(function(env)
    local Companion, C4Driver = Driver.Companion, Driver.C4Driver
    C4Driver.add_variables()
    Companion.current_app = { identifier = "com.netflix.Netflix", name = "Netflix" }
    C4Driver.publish_current_app()
    assert_eq(env.variables.CURRENT_APP[1], "Netflix", "app name variable")
    assert_eq(env.variables.CURRENT_APP_ID[1], "com.netflix.Netflix", "app id variable")
    assert_eq(#env.events, 0, "the first app after load is not a change")
    C4Driver.publish_current_app()
    Companion.current_app = { identifier = "com.disney.disneyplus", name = "Disney+" }
    C4Driver.publish_current_app()
    assert_eq(table.concat(env.events, ","), "App Changed", "one change")
  end)
end

function tests.held_button_releases_once_and_times_out()
  with_driver_c4(function(env)
    local Companion, C4Driver = Driver.Companion, Driver.C4Driver
    local function last() return Companion.sent_messages[#Companion.sent_messages]._c end
    Companion.sent_messages = {}
    ReceivedFromProxy(5001, "RIGHT", { BEGIN = "1" })
    assert_eq(last()._hBtS, 1, "long press holds the button down")
    assert_eq(env.timers[Companion.hold_release_timer][1], 10000, "default Max Hold Time")
    ReceivedFromProxy(5001, "RIGHT", { BEGIN = "1" })
    assert_eq(#Companion.sent_messages, 1, "a repeated press is not resent")

    ReceivedFromProxy(5001, "START_UP", {})
    assert_eq(#Companion.sent_messages, 3, "a new press releases the old button first")
    assert_eq(Companion.sent_messages[2]._c._hidC, 4, "right released")
    assert_eq(Companion.sent_messages[2]._c._hBtS, 2, "release state")
    assert_eq(last()._hidC, 1, "up pressed")

    ReceivedFromProxy(5001, "END_RIGHT", {})
    assert_eq(#Companion.sent_messages, 3, "a release for a button not held is dropped")

    Properties["Max Hold Time"] = "3"
    ReceivedFromProxy(5001, "STOP_UP", {})
    ReceivedFromProxy(5001, "START_DOWN", {})
    assert_eq(env.timers[Companion.hold_release_timer][1], 3000, "Max Hold Time property")
    env.timers[Companion.hold_release_timer][2]()
    assert_eq(last()._hidC, 2, "timeout releases the held button")
    assert_eq(last()._hBtS, 2, "timeout release state")
    assert_eq(env.events[#env.events], "Hold Timed Out", "timeout event")
    local count = #Companion.sent_messages
    ReceivedFromProxy(5001, "STOP_DOWN", {})
    assert_eq(#Companion.sent_messages, count, "the late release is dropped")

    ReceivedFromProxy(5001, "START_SELECT", {})
    C4Driver.note_companion_session("SESSION_ACTIVE")
    C4Driver.note_companion_session("DISCONNECTED")
    assert_eq(Companion.held_button, nil, "a dropped session forgets the held button")
  end)
end

function tests.conditionals_read_live_state()
  with_driver_c4(function()
    local Companion = Driver.Companion
    Companion.proxy_play_state = "PLAY"
    Companion.attention_state = 2
    Companion.current_app = { identifier = "com.netflix.Netflix", name = "Netflix" }
    assert_eq(TestCondition("IS_PLAYING", { VALUE = "Playing" }), true, "playing")
    assert_eq(TestCondition("IS_PLAYING", { VALUE = "Not Playing" }), false, "not playing")
    assert_eq(TestCondition("IS_PAUSED", { VALUE = "Not Paused" }), true, "not paused")
    assert_eq(TestCondition("IS_SCREENSAVER", { VALUE = "On" }), true, "screensaver on")
    assert_eq(TestCondition("IS_ASLEEP", { VALUE = "Awake" }), true, "awake")
    assert_eq(TestCondition("IS_CONNECTED", { VALUE = "Connected" }), false, "not connected")
    assert_eq(TestCondition("CURRENT_APP", { VALUE = " netflix ", LOGIC = "EQUAL" }), true, "app by name")
    assert_eq(TestCondition("CURRENT_APP", { VALUE = "com.netflix.Netflix", LOGIC = "NOT_EQUAL" }), false,
      "app by bundle id, negated")
    assert_eq(TestCondition("NOPE", {}), false, "unknown conditional")
  end)
end

local function with_voice_c4(push_to_talk, body)
  local old_c4, old_properties, old_persist = C4, Properties, PersistData
  local Voice = Driver.C4Driver.Voice
  local saved_url, saved_available, saved_added = Voice.ptt_url, Voice.available, Voice.status_added
  local env = { device = {}, proxy = {}, lists = {}, variables = {} }
  C4 = {
    GetCapability = function(_, name) return name == "push-to-talk" and push_to_talk or nil end,
    GetDevicesByC4iName = function(_, name) return name == "AppleBridge.c4z" and { [77] = "Apple Bridge" } or {} end,
    GetDeviceID = function() return 1150 end,
    GetDriverFileName = function() return push_to_talk and "appleTV.c4z" or "control4_apple_tv.c4z" end,
    SendToDevice = function(_, id, cmd, params) env.device[#env.device + 1] = { id, cmd, params } end,
    SendToProxy = function(_, binding, cmd, params) env.proxy[#env.proxy + 1] = { binding, cmd, params } end,
    UpdatePropertyList = function(_, name, items) env.lists[name] = items end,
    AddVariable = function(_, name, value) env.variables[name] = value end,
    SetVariable = function(_, name, value) env.variables[name] = value end,
  }
  Properties, PersistData = {}, {}
  Voice.ptt_url, Voice.available, Voice.status_added = "", {}, nil
  local ok, err = pcall(body, env, Voice)
  Voice.ptt_url, Voice.available, Voice.status_added = saved_url, saved_available, saved_added
  C4, Properties, PersistData = old_c4, old_properties, old_persist
  if not ok then error(err, 0) end
end

function tests.voice_build_activates_through_applebridge_and_answers_voice_coordinator()
  with_voice_c4("True", function(env, Voice)
    local url = "c4vc://1234567890@192.0.2.10:9251/"
    PersistData.CurAppleTV = "Den [2]"
    Voice.init()
    assert_eq(env.variables["AppleTV Status"], "Not Activated: No IR Configured", "starts not activated")
    env.device = {}
    ExecuteCommand("AVAILABLE_CHANGED", { ["2"] = "Den", ["5"] = "Bedroom" })
    assert_eq(env.lists["Apple TV Selector"], "Not Activated [0],Bedroom [5],Den [2]", "selector list")
    assert_eq(Properties["Apple TV Selector"], "Den [2]", "the native driver's selection carries over")
    assert_eq(env.device[1][1], 77, "sent to AppleBridge")
    assert_eq(env.device[1][2], "ACTIVATE", "activate")
    assert_eq(env.device[1][3].REMOTE, "Den [2]", "remote")
    assert_eq(env.device[1][3].ID, 1150, "own device id")

    ExecuteCommand("ACTIVE", { URL = url, ID = "2" })
    assert_eq(env.proxy[1][2], "SET_PTT_URL", "proxy learns the PTT URL")
    assert_eq(env.proxy[1][3].URL, url, "url")
    assert_eq(env.proxy[1][3].Protocol, "Control4", "protocol")
    assert_eq(Properties["Voice Status"], "Active", "status")
    assert_eq(PersistData.PTT_URL, url, "url survives a driver update")
    assert_eq(env.variables["AppleTV Status"], "Remote Activated: IP Control Enabled",
      "Voice Coordinator reads the native activation status")
    assert_eq(UIRequest("GET_VOICE_TARGET_TYPE", {}), "<TargetType>appletv</TargetType>", "target type")
    assert_eq(UIRequest("GET_VOICE_TARGET_CONFIG", {}), "<TargetConfig>" .. url .. "</TargetConfig>", "config")
    assert_eq(UIRequest("GET_PTT_URL", {}), "<PTT><URL>" .. url .. "</URL><Protocol>Control4</Protocol></PTT>",
      "ptt url")

    OnPropertyChanged("Apple TV Selector")
    Properties["Apple TV Selector"] = "Bedroom [5]"
    OnPropertyChanged("Apple TV Selector")
    assert_eq(env.device[#env.device][3].REMOTE, "Bedroom [5]", "choosing another Apple TV activates it")
    assert_eq(PersistData.CurAppleTV, "Bedroom [5]", "selection persisted")

    ExecuteCommand("NOT_ACTIVE", {})
    assert_eq(env.proxy[#env.proxy][3].URL, "", "not active clears the URL")
    assert_eq(UIRequest("GET_VOICE_TARGET_CONFIG", {}), "<TargetConfig></TargetConfig>", "empty config")
    assert_eq(env.variables["AppleTV Status"], "Not Activated: No IR Configured", "deactivated")
    assert_eq(Driver.C4Driver.asset_url("icons/x.png"), "controller://driver/appleTV/icons/x.png", "asset path")

    Voice.ptt_url = ""
    PersistData.PTT_URL = url
    env.device = {}
    Voice.init()
    assert_eq(Voice.ptt_url, url, "init restores the saved URL")
    assert_eq(env.variables["AppleTV Status"], "Remote Activated: IP Control Enabled",
      "a restart is activated before AppleBridge resends ACTIVE")
    assert_eq(env.device[1][3].REMOTE, "Bedroom [5]", "init reactivates the saved Apple TV")
  end)
end

function tests.standard_build_stays_out_of_the_voice_path()
  with_voice_c4(nil, function(env, Voice)
    PersistData.CurAppleTV = "Den [2]"
    Voice.init()
    ExecuteCommand("AVAILABLE_CHANGED", { ["2"] = "Den" })
    assert_eq(#env.device, 0, "never activates a HomeKit remote")
    assert_eq(env.variables["AppleTV Status"], nil, "no activation status variable")
    assert_eq(UIRequest("GET_VOICE_TARGET_TYPE", {}), "<TargetType></TargetType>", "no target type")
    assert_eq(UIRequest("GET_PTT_URL", {}), "<PTT><URL></URL><Protocol></Protocol></PTT>", "no PTT")
    assert_eq(Driver.C4Driver.asset_url("icons/x.png"), "controller://driver/control4_apple_tv/icons/x.png",
      "asset path")
  end)
end

function tests.app_list_populates_launch_app_dynamic_list_and_launches_selection()
  local old_properties = Properties
  local old_c4 = C4
  local property_lists = {}
  Properties = {}
  C4 = {
    UpdatePropertyList = function(_, name, items)
      property_lists[name] = items
    end,
  }
  Driver.Companion.sent_messages = {}
  Driver.Companion.app_list = {}
  Driver.Companion.app_list_rows = {}

  Driver.C4Driver.handle_companion_message({
    _i = "FetchLaunchableApplicationsEvent",
    _t = 3,
    _c = {
      ["com.netflix.Netflix"] = "Netflix",
      ["com.google.ios.youtube"] = "YouTube",
    },
  })

  assert(property_lists["Launch App"]:match("Netflix | com.netflix.Netflix"), "launch app list contains Netflix")
  assert(property_lists["Launch App"]:match("YouTube | com.google.ios.youtube"), "launch app list contains YouTube")

  Properties["Launch App"] = "Netflix | com.netflix.Netflix"
  Driver.C4Driver.launch_selected_app()
  local launch = Driver.Companion.sent_messages[#Driver.Companion.sent_messages]
  assert_eq(launch._i, "_launchApp", "selected app launches")
  assert_eq(launch._c._bundleID, "com.netflix.Netflix", "selected app bundle")

  C4 = old_c4
  Properties = old_properties
end

function tests.picking_a_launch_app_row_launches_it_after_late_init()
  local old_properties = Properties
  local C4Driver, Companion = Driver.C4Driver, Driver.Companion
  local saved_replayed, saved_last = C4Driver.properties_replayed, C4Driver.last_selected_app
  local ok, err = pcall(function()
    Properties = {}
    Companion.app_list = { ["com.netflix.Netflix"] = "Netflix", ["com.google.ios.youtube"] = "YouTube" }
    local _, rows = Companion.parse_app_list(Companion.app_list)
    Companion.app_list_rows = rows
    local function launched()
      local last = Companion.sent_messages[#Companion.sent_messages]
      return last and last._i == "_launchApp" and last._c._bundleID or nil
    end

    C4Driver.properties_replayed = nil
    Companion.sent_messages = {}
    Properties["Launch App"] = "Netflix | com.netflix.Netflix"
    OnPropertyChanged("Launch App")
    assert_eq(launched(), nil, "the late-init replay of a saved pick doesn't launch")

    C4Driver.properties_replayed = true
    OnPropertyChanged("Launch App")
    assert_eq(launched(), "com.netflix.Netflix", "a pick launches")
    assert_eq(Properties["Launch App"], "", "the pick is cleared")

    Properties["Launch App"] = "YouTube | com.google.ios.youtube"
    OnPropertyChanged("Launch App")
    assert_eq(launched(), "com.google.ios.youtube", "the next pick launches")

    Companion.sent_messages = {}
    OnPropertyChanged("Launch App")
    assert_eq(#Companion.sent_messages, 0, "the cleared value launches nothing")
    ExecuteCommand("LUA_ACTION", { ACTION = "LAUNCH_SELECTED_APP" })
    assert_eq(launched(), "com.google.ios.youtube", "the action relaunches the last pick")
  end)
  C4Driver.properties_replayed, C4Driver.last_selected_app = saved_replayed, saved_last
  Properties = old_properties
  if not ok then error(err, 0) end
end

function tests.print_app_list_outputs_row_identifier()
  local old_print = print
  local lines = {}
  print = function(line)
    lines[#lines + 1] = tostring(line)
  end

  Driver.Companion.app_list_rows = {
    { name = "Netflix", identifier = "com.netflix.Netflix" },
  }

  local ok = Driver.C4Driver.print_app_list()
  assert_eq(ok, true, "print app list succeeds")
  assert_eq(lines[2], "[AppleTV]   Netflix | com.netflix.Netflix", "printed identifier")

  print = old_print
end

function tests.response_matching_adds_identifier_for_app_list()
  local received
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    crypto = {
      encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
      decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
    },
    transport = {
      Write = function() end,
    },
    on_message = function(message) received = message end,
  })
  client.session = Driver.CompanionSession.new("out", "in", client.crypto)
  client.state = "SESSION_ACTIVE"
  local request = client:send_or_queue_opack("FetchLaunchableApplicationsEvent", {}, 2)
  local response_payload = Driver.OPACK.encode(Driver.OPACK.dict({
    { "_t", 3 },
    { "_c", Driver.OPACK.dict({ { "com.netflix.Netflix", "Netflix" } }) },
    { "_x", request._x },
  }))
  client:receive(client.session:encode_frame(Driver.CompanionFrame.E_OPACK, response_payload))
  assert_eq(received._i, "FetchLaunchableApplicationsEvent", "matched response gets request identifier")
  assert_eq(received._c["com.netflix.Netflix"], "Netflix", "response content preserved")
end

function tests.disconnect_companion_keeps_credentials()
  local old_properties = Properties
  Properties = {}
  local closed = false
  local credentials = { type = "HAP" }
  Driver.Companion.credentials = credentials
  Driver.Companion.client = {
    close = function()
      closed = true
    end,
  }

  Driver.C4Driver.disconnect_companion()
  assert_eq(closed, true, "client close called")
  assert_eq(Driver.Companion.credentials, credentials, "credentials retained")
  assert_eq(Driver.Companion.client, nil, "client cleared")
  assert_eq(Properties["Connection State"], "Disconnected", "disconnect state")
  assert_eq(Driver.Companion.state, "Disconnected", "disconnect companion state")
  assert_eq(Driver.AirPlay.monitor_state, "STOPPED", "disconnect stops AirPlay monitor")
  Properties = old_properties
end

function tests.connection_state_also_publishes_companion_state()
  local old_properties = Properties
  Properties = {}
  Driver.C4Driver.set_connection_state("SESSION_ACTIVE")
  assert_eq(Properties["Connection State"], "SESSION_ACTIVE", "connection state")
  assert_eq(Driver.Companion.state, "SESSION_ACTIVE", "companion state")
  Properties = old_properties
end

local function with_watchdog_client(state, fields, body)
  local saved = {
    properties = Properties,
    client = Driver.Companion.client,
    now_ms = Driver.C4Driver.now_ms,
  }
  local env = { closed = false, connects = 0, keepalives = 0, now = 0 }

  Properties = {}
  Driver.C4Driver.now_ms = function() return env.now end

  local client = {
    state = state,
    credentials = { type = "HAP" },
    transport = { Close = function() env.closed = true end },
    pending_commands = { { identifier = "_launchApp" } },
    pending_responses = {},
    response_timeout_ms = 30000,
  }
  for key, value in pairs(fields or {}) do client[key] = value end
  setmetatable(client, { __index = Driver.CompanionClient })
  client.connect = function(self)
    env.connects = env.connects + 1
    self.connecting = true
  end
  client.send_keepalive = function(self)
    env.keepalives = env.keepalives + 1
    self.keepalive_sent_at_ms = Driver.C4Driver.now_ms()
    return true
  end
  env.client = client
  Driver.Companion.client = client

  local ok, err = pcall(body, env)

  Properties = saved.properties
  Driver.Companion.client = saved.client
  Driver.C4Driver.now_ms = saved.now_ms
  if not ok then error(err, 2) end
end

function tests.companion_watchdog_probes_idle_session_instead_of_reconnecting()
  with_watchdog_client("SESSION_ACTIVE", { session = {}, last_rx_ms = 1000 }, function(env)
    env.now = 1000 + Driver.Companion.keepalive_idle_ms + 1

    Driver.C4Driver.check_companion_watchdog()

    assert_eq(env.keepalives, 1, "idle session probed")
    assert_eq(env.closed, false, "idle session NOT torn down")
    assert_eq(env.connects, 0, "no reconnect for an idle session")
    assert_eq(Properties["Connection State"], nil, "connection state untouched")
  end)
end

function tests.companion_watchdog_leaves_a_busy_session_alone()
  with_watchdog_client("SESSION_ACTIVE", { session = {}, last_rx_ms = 1000 }, function(env)
    env.now = 1000 + math.floor(Driver.Companion.keepalive_idle_ms / 2)

    Driver.C4Driver.check_companion_watchdog()

    assert_eq(env.keepalives, 0, "busy session is not probed")
    assert_eq(env.closed, false, "busy session not torn down")
  end)
end

function tests.companion_watchdog_clears_probe_when_traffic_resumes()
  with_watchdog_client("SESSION_ACTIVE", { session = {} }, function(env)
    env.client.keepalive_sent_at_ms = 5000
    env.client.last_rx_ms = 5200
    env.now = 5000 + Driver.Companion.keepalive_timeout_ms + 1

    Driver.C4Driver.check_companion_watchdog()

    assert_eq(env.client.keepalive_sent_at_ms, nil, "answered probe cleared")
    assert_eq(env.closed, false, "session with fresh traffic not torn down")
    assert_eq(env.connects, 0, "no reconnect when the probe was answered")
  end)
end

function tests.companion_watchdog_reconnects_when_probe_goes_unanswered()
  with_watchdog_client("SESSION_ACTIVE", { session = {} }, function(env)
    env.client.keepalive_sent_at_ms = 5000
    env.client.last_rx_ms = 1000
    env.now = 5000 + Driver.Companion.keepalive_timeout_ms + 1

    Driver.C4Driver.check_companion_watchdog()

    assert_eq(env.closed, true, "dead session torn down")
    assert_eq(env.connects, 1, "reconnect requested")
    assert_eq(#env.client.pending_commands, 1, "queued commands preserved")
    assert_eq(Properties["Connection State"], "DISCONNECTED", "watchdog disconnect state")
  end)
end

function tests.companion_watchdog_still_unsticks_a_stalled_startup()
  with_watchdog_client("SESSION_STARTING", { last_rx_ms = 1000 }, function(env)
    env.now = 1000 + Driver.Companion.watchdog_stale_ms + 1

    Driver.C4Driver.check_companion_watchdog()

    assert_eq(env.keepalives, 0, "no probe before the session is ready")
    assert_eq(env.closed, true, "stalled startup torn down")
    assert_eq(env.connects, 1, "stalled startup reconnects")
  end)
end

function tests.companion_keepalive_sends_system_info()
  local old_client = Driver.Companion.client
  local writes = {}
  local client = Driver.CompanionClient.new({
    credentials = Driver.Credentials.parse(table.concat({
      Driver.Bytes.hex(string.rep("\x01", 32)),
      Driver.Bytes.hex(string.rep("\x02", 32)),
      Driver.Bytes.hex("ATV-ID"),
      Driver.Bytes.hex("CLIENT-ID"),
    }, ":")),
    crypto = {
      encrypt = function(_, plaintext) return plaintext .. string.rep("\0", 16) end,
      decrypt = function(_, ciphertext) return ciphertext:sub(1, #ciphertext - 16) end,
    },
    transport = { Write = function(_, data) writes[#writes + 1] = data end },
  })
  client.session = Driver.CompanionSession.new("out", "in", client.crypto)
  client.state = "SESSION_ACTIVE"

  local ok, err = pcall(function()
    assert_eq(client:send_keepalive(), true, "keepalive sent on a ready session")
    assert_eq(#writes, 1, "keepalive wrote one frame")
    local decoded = client.session:try_decode(writes[1])
    local message = Driver.OPACK.decode(decoded.payload)
    assert_eq(message._i, "_systemInfo", "keepalive probes with _systemInfo")
    assert(client.keepalive_sent_at_ms ~= nil, "outstanding probe recorded")

    client:clear_runtime_state({ clear_pending_commands = false })
    assert_eq(client.keepalive_sent_at_ms, nil, "probe cleared on teardown")

    client.state = "CONNECTED"
    assert_eq(client:send_keepalive(), false, "no keepalive before the session is ready")
  end)

  Driver.Companion.client = old_client
  if not ok then error(err, 2) end
end

function tests.airplay_monitor_watchdog_sends_heartbeat()
  local old_properties = Properties
  local old_client = Driver.AirPlay.control_client
  local old_enabled = Driver.AirPlay.monitor_enabled
  local old_last = Driver.AirPlay.monitor_last_activity_ms
  local old_now = Driver.C4Driver.now_ms
  local sent = false

  Properties = {}
  Driver.AirPlay.monitor_enabled = true
  Driver.AirPlay.monitor_last_activity_ms = 1000
  Driver.C4Driver.now_ms = function() return 2000 end
  Driver.AirPlay.control_client = {
    data_channel = {
      transport = {},
      send_heartbeat = function()
        sent = true
      end,
    },
  }

  Driver.C4Driver.check_airplay_monitor_watchdog()
  assert_eq(sent, true, "watchdog heartbeat sent")
  assert_eq(Driver.AirPlay.control_client ~= nil, true, "active monitor remains connected")

  Properties = old_properties
  Driver.AirPlay.control_client = old_client
  Driver.AirPlay.monitor_enabled = old_enabled
  Driver.AirPlay.monitor_last_activity_ms = old_last
  Driver.C4Driver.now_ms = old_now
end

function tests.room_power_scopes_airplay_monitor()
  local old_c4 = C4
  local old_set_timer = SetTimer
  local old_cancel_timer = CancelTimer
  local old_properties = Properties
  local old_airplay_credentials = Driver.AirPlay.credentials
  local old_state = Driver.state
  local old_monitor_enabled = Driver.AirPlay.monitor_enabled
  local old_client = Driver.AirPlay.control_client
  local old_companion_client = Driver.Companion.client
  local scheduled = {}
  local cancelled = {}
  local closed = false

  C4 = { GetDeviceID = function() return 42 end }
  SetTimer = function(name, delay, fn)
    scheduled[#scheduled + 1] = { name = name, delay = delay, fn = fn }
    return name
  end
  CancelTimer = function(name)
    cancelled[#cancelled + 1] = name
  end
  Properties = {}
  Driver.state = {}
  Driver.AirPlay.credentials = { type = "HAP" }
  Driver.AirPlay.monitor_enabled = false
  Driver.AirPlay.control_client = nil
  Driver.Companion.client = { state = "SESSION_ACTIVE", needs_reconnect = function() return false end }

  ReceivedFromProxy(5002, "ON", {})

  assert_eq(#scheduled, 1, "room on schedules monitor start")
  assert_eq(scheduled[1].name, "AppleTV_airplay_monitor_start", "monitor start timer")
  assert_eq(Driver.AirPlay.monitor_state, "SCHEDULED", "monitor scheduled state")

  Driver.AirPlay.monitor_enabled = true
  Driver.AirPlay.control_client = {
    close = function()
      closed = true
    end,
  }
  Driver.Companion.sent_messages = {}

  ReceivedFromProxy(5002, "OFF", {})

  assert_eq(#Driver.Companion.sent_messages, 0, "room off defaults to no remote command")
  assert_eq(closed, true, "room off closes monitor client")
  assert_eq(Driver.AirPlay.monitor_enabled, false, "room off disables monitor")
  assert_eq(Driver.AirPlay.control_client, nil, "room off clears monitor client")
  assert_eq(Driver.AirPlay.monitor_state, "STOPPED", "monitor stopped state")
  assert_contains(cancelled, "AppleTV_airplay_monitor_start", "room off cancels scheduled start")
  assert_contains(cancelled, "AppleTV_airplay_monitor_retry", "room off cancels retry")
  assert_contains(cancelled, "AppleTV_airplay_monitor_watchdog", "room off cancels watchdog")

  C4 = old_c4
  SetTimer = old_set_timer
  CancelTimer = old_cancel_timer
  Properties = old_properties
  Driver.AirPlay.credentials = old_airplay_credentials
  Driver.state = old_state
  Driver.AirPlay.monitor_enabled = old_monitor_enabled
  Driver.AirPlay.control_client = old_client
  Driver.Companion.client = old_companion_client
end

function tests.airplay_monitor_watchdog_restarts_stale_channel()
  local old_properties = Properties
  local old_client = Driver.AirPlay.control_client
  local old_enabled = Driver.AirPlay.monitor_enabled
  local old_last = Driver.AirPlay.monitor_last_activity_ms
  local old_stale = Driver.AirPlay.monitor_stale_ms
  local old_now = Driver.C4Driver.now_ms
  local closed = false

  Properties = {}
  Driver.AirPlay.monitor_enabled = true
  Driver.AirPlay.monitor_last_activity_ms = 1000
  Driver.AirPlay.monitor_stale_ms = 500
  Driver.C4Driver.now_ms = function() return 2000 end
  Driver.AirPlay.control_client = {
    data_channel = {
      transport = {},
    },
    close = function()
      closed = true
    end,
  }

  Driver.C4Driver.check_airplay_monitor_watchdog()
  assert_eq(closed, true, "stale monitor closes old client")
  assert_eq(Driver.AirPlay.control_client, nil, "stale monitor clears old client")
  assert_eq(Driver.AirPlay.monitor_state, "STALE", "stale monitor state")
  assert_eq(Properties["Connection State"], nil, "metadata failure does not alter control state")

  Properties = old_properties
  Driver.AirPlay.control_client = old_client
  Driver.AirPlay.monitor_enabled = old_enabled
  Driver.AirPlay.monitor_last_activity_ms = old_last
  Driver.AirPlay.monitor_stale_ms = old_stale
  Driver.C4Driver.now_ms = old_now
end

function tests.srp_vectors_match_pyatv_srptools()
  local vectors = {
    pin = "1234",
    salt = "0102030405060708090a0b0c0d0e0f10",
    a = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    x = "38aeb8f8f46de00187e6642bf2431424243369f93b436bb1d4c7742eb2922c741b50ef9d9a7c6c8f02ef61c49065298eebc5b0408c3b87ccf133b18b8d1d04de",
    A = "203e5bc55133e8d2917aac4b7d78b82c725d9085efc46dd33c449ebfb09816bee2ae6e218c9873a99a1e01bd0e7ca47edca05889319bfebb30bdea7701cba20c6419a59b7c6ee0f80c59fcb9ec9e43da57885775e6d343288c7bdca766361e511c8d7f1ac4c521c2fbdd22e145fb83fcf0722949ab5520de4963661c5d27658a010cb50514a6d8ff10a8448117545c4a9cd12002b1bf0f81775f0426ad609d2eaaee21736fc6d766a9e8977a4b467c1a67a4de79e6c185b555028633cd028b3917fc6f0d8e07871b2d531ea6e4f9f5bbed5cf6aaee6f1f429126c6bac9644df264bf61fcf5a8c5a42c99d42f1bf87c89488649991be2bcdce6c1d87a6a463a7998150a20b33e7fbbcaa366e8a77c5529421dadf8132ef97e09d30eadae3149b8f15025354b7c6148fbd754c9ca6caead032f4e322fc93049805f5ea415bf535deab62f603340cc2d9bd99874c9bdf2c6a07d1963bfb79ee527fc252db63696b00ec434bdc69e9158ba02ac9dbe0ff85e5263c57f178dd4d529eaa23940ed2e47",
    B = "f81399b8a8414df7d5073b9308a3935d7bf363e1ba08fee455ea4973dcd5b6e086433b4e8250dcca821681e51d0596b6c94887fd9cd5fd7fcedd1fe2af3650fc535d77c25b8041af40a10dc0be2228e7d5ef0e8ca919c48200d673ddea6bb792fc1186ea527ff0ecddfe59687e9bb089116bcd5383e78ab9e2c5b2f14038363faf7b4610cce1dd2093f7eb36e767596274e31d7973d44f162bf4e61fbbde5d0f6e67871bd2e1afd1162bd011809b2e47d6b4289433fc1190168a421854190ff47503a295a0d9b8a9e2ea89682c30c05da1f30a38490ed848112c345029dc3011994b33ecdd07e6fd0268d366ee9c5958322a3dcd5e24ac0ba4c1968ff3353ef725489e4939cef2c0f1b25b8f839bcdb37ac90763a4414b79b45cf5d81825ff6eafa6a928b5a566554fd38615ac053aafe0c6e904a991c1c30efff106aab7aaee002b1c2aa6b0f922487f675be7d8d6c45b87fe3a3acfe5f2c9659d63d6ea1f4f124f5f65504c3021b651dee60ddd2a207b73a44fbfb3c60f713abe4c00914831",
    u = "952b387d311bfbfef5227758f683a0154d17e0090cd5f0a601a17690f793e3a3c67447f1e9f564ce2e489d6c6cfbefbf5eb73b94ed8a709200256a5e60724c8a",
    K = "336ad7e31250344ad8bc609e26e73f14766b43b756eda35b39b199e5835e7a4a20548c0eb763e7bdd09b7307dfaa695e418b73282b656858d12b52b5587d0067",
    M1 = "23241f87768048087f4f65154f339e4c55c4504d6cdf3458acce212dc9d781a5e26b85b1442402b67ab7088947ce21fd8469c1644811c60dbdbe7d27985f1cbe",
    M2 = "7a7c66303dccd0609c7df1d5ab3cd7f1062b4fff9754bda5a8b2814ba8374f9bbc6af072f764e93cdcf807325fbc830dfb1d19b5f52321b131cd040e874aac59",
  }
  local sha_vectors = {
    inner = "0bd484fe9c62b5165b2c6aa6775153a129c1b241144138894065d5f1651df8df27780b99d35bdb7477aacfe426d043156e965fcbde4c4729dcc8581a9c9538e2",
    h_n = "ba8900b220aed4bbaaaaa9c6e3afe0f5d4e2ba69d364dc910d9eb00b5891a5f42551427fb8f570a9d14bd13ea1c869ca8587e0181b1fc1496efeb934cb1e7c46",
    h_g = "095f3e448a55fa2c3c7049c01dcf12fb87c44477cf367993132ca74c92a27a1eaaa341c2fd5724ea449cec2728547e80edbb7e6029891c5ffd157e283ebb41e5",
    h_user = "cd3fa890ac891aa9a9d23346f1e4f698b01240ad810cf029d5d57fc79f1b1fc4e2c40862dfb3828ed2c58aa80f678a45a7f4d78b9c4ac33fdc5546f2a10430b3",
    k = "a9c2e2559bf0ebb53f0cbbf62282906bede7f2182f00678211fbd5bde5b285033a4993503b87397f9be5ec02080fedbc0835587ad039060879b8621e8c3659e0",
    s_input = "afca1c213eb79915a21c424415e3803947c6f0766e64970cdfcad6f95505df69cfead9ad2ed74113dac56c8789e1b9e24d6a9d7362fb7ff21a2e778e5a3ec1a314565bafa28fb53506370612a487244d746dff016c9f3d7d4dc38da1b367f6594e062f2cd2dcf3aa74aad800c6e847243026490c833687c6c543ef376f5c0b16ca1afd3698df568655b608270f5ea1bac890853834678450feee78281b0e1a50b5af299f3b37a977b8a954708d4466434f019d4d1d18f85b07b486725948b18d34fce17bf929b6f441d1c01b2f28c360df751715bfadfb53e14fa2acdf7d82d07492e085f161a1784228bd4565f3a3ebea099847f7087fb019621dcb79d505dbc218142f3521d3b414484a82cc7ac12e0ed7955617053a1ed14864c9086233fb77a122797bd21a86722c99cb300dba2e67f78ba1cc8bc3d2110eec581c377a478ab55f91bd511f6e5f22c8e518368596e6b2c8f32156aac326b1fa74eaf3e86ba6f36dc0de4ed9013000a8fc3ff0f597376342518e0484ef862d37f3d8fee01d",
  }

  local salt = Driver.Bytes.from_hex(vectors.salt)
  local a_bytes = Driver.Bytes.from_hex(vectors.a)
  local B_bytes = Driver.Bytes.from_hex(vectors.B)
  local A_bytes = Driver.Bytes.from_hex(vectors.A)
  local K = Driver.Bytes.from_hex(vectors.K)
  local M1 = Driver.Bytes.from_hex(vectors.M1)
  local h_n = Driver.Bytes.from_hex(sha_vectors.h_n)
  local h_g = Driver.Bytes.from_hex(sha_vectors.h_g)
  local h_user = Driver.Bytes.from_hex(sha_vectors.h_user)

  local map = {}
  map[Driver.Bytes.hex("Pair-Setup:" .. vectors.pin)] = sha_vectors.inner
  map[Driver.Bytes.hex(salt .. Driver.Bytes.from_hex(sha_vectors.inner))] = vectors.x
  map[Driver.Bytes.hex(Driver.SRP.N_BYTES .. string.rep("\0", 383) .. string.char(5))] = sha_vectors.k
  map[Driver.Bytes.hex(A_bytes .. B_bytes)] = vectors.u
  map[sha_vectors.s_input] = vectors.K
  map[Driver.Bytes.hex(Driver.SRP.N_BYTES)] = sha_vectors.h_n
  map[Driver.Bytes.hex(string.char(5))] = sha_vectors.h_g
  map[Driver.Bytes.hex("Pair-Setup")] = sha_vectors.h_user
  map[Driver.Bytes.hex(xor_bytes(h_n, h_g) .. h_user .. salt .. A_bytes .. B_bytes .. K)] = vectors.M1
  map[Driver.Bytes.hex(A_bytes .. M1 .. K)] = vectors.M2

  local ossl_bn = require("openssl").bn
  local function bn_be(v, len)
    local b = ossl_bn.totext(v)
    return string.rep("\0", len - #b) .. b
  end

  local old_sha512 = Driver.SRP.sha512
  local old_initialized = Driver.SRP._initialized
  local old_k = Driver.SRP._k_bytes
  Driver.SRP._initialized = false
  Driver.SRP._k_bytes = nil
  Driver.SRP.sha512 = function(data)
    local digest = map[Driver.Bytes.hex(data)]
    assert(digest, "unexpected SRP SHA-512 input: " .. Driver.Bytes.hex(data))
    return Driver.Bytes.from_hex(digest)
  end

  local ok, err = pcall(function()
    local x = Driver.SRP.compute_x(salt, vectors.pin)
    assert_eq(Driver.Bytes.hex(bn_be(x, 64)), vectors.x, "SRP x")

    local A = Driver.SRP.compute_A(a_bytes)
    assert_eq(Driver.Bytes.hex(A), vectors.A, "SRP A")

    local u = Driver.SRP.compute_u(A, B_bytes)
    assert_eq(Driver.Bytes.hex(bn_be(u, 64)), vectors.u, "SRP u")

    local computed_K = Driver.SRP.compute_session_key(B_bytes, a_bytes, x, u)
    assert_eq(Driver.Bytes.hex(computed_K), vectors.K, "SRP K")

    local computed_M1 = Driver.SRP.compute_M1(A, B_bytes, computed_K, salt)
    assert_eq(Driver.Bytes.hex(computed_M1), vectors.M1, "SRP M1")
    assert_eq(Driver.SRP.verify_M2(A, computed_M1, computed_K, Driver.Bytes.from_hex(vectors.M2)), true, "SRP M2 verify")
  end)

  Driver.SRP.sha512 = old_sha512
  Driver.SRP._initialized = old_initialized
  Driver.SRP._k_bytes = old_k

  if not ok then
    error(err, 2)
  end
end

function tests.srp_session_key_rejects_degenerate_b_and_u()
  local bn = require("openssl").bn
  local a_bytes = string.rep("\1", 32)
  local x, u = bn.number(7), bn.number(3)
  local zero_b = string.rep("\0", 384)
  local ok, err = pcall(Driver.SRP.compute_session_key, zero_b, a_bytes, x, u)
  assert(not ok and tostring(err):find("B is 0 mod N"), "B == 0 aborts: " .. tostring(err))
  ok, err = pcall(Driver.SRP.compute_session_key, Driver.SRP.N_BYTES, a_bytes, x, u)
  assert(not ok and tostring(err):find("B is 0 mod N"), "B == N aborts: " .. tostring(err))
  ok, err = pcall(Driver.SRP.compute_session_key, string.rep("\0", 383) .. "\2", a_bytes, x, bn.number(0))
  assert(not ok and tostring(err):find("u is 0"), "u == 0 aborts: " .. tostring(err))
end

function tests.x25519_ladder_matches_reference_vectors()
  -- RFC 7748 5.2 #2, a non-canonical u (top bit set), and random cases;
  -- expected values from Python cryptography (OpenSSL).
  local cases = {
    { "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
      "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
      "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957" },
    { "6df36beef58ecd837d91878599c4a8717892a0eaa458181d9322f4e352fde7ca",
      string.rep("ff", 32),
      "6915951f999e6495f6d21cd6f588a26e23ee13d282b5335cb0a0b1d03d9be173" },
    { "b0eb83aa9fe8d21fa0ba42a54b4f792f0e39038244fc088e0b93f2b3bdbf2b7c",
      "f0f39fa55d1521cde0ce7861584e5147d9bfcc6a3eb262a013ec32454e20801c",
      "de8207967197d4e28d876ccffee993c314c5e511e7b9244ea2a89d7b713e1d65" },
    { "f4e6f0deabd86dad3a30920d36d4f90d46b5139285d694f2c6ea293da4c703e2",
      "4b15ca5b67d65b8b98b77485ae523a2f62af01c7b9683037d8fdd1ab9a9661dd",
      "0196e23a65eb651dede1bc50c0231ac3c92a674bc5c55982150bc80f1bb5eb2a" },
  }
  local B, X = Driver.Bytes, Driver.X25519Pure
  local zero = string.rep("\0", 32)
  for i, c in ipairs(cases) do
    local k, u = B.from_hex(c[1]), B.from_hex(c[2])
    assert_eq(B.hex(X.mul(k, u)), c[3], "ladder case " .. i)
  end
  local k = B.from_hex(cases[1][1])
  assert_eq(X.mul(k, zero), zero, "ladder low-order point")
end

function tests.ed25519_sign_and_verify_accept_good_and_reject_tampered()
  -- RFC 8032 7.1 test 2 and a 420-byte message; expected values from Python cryptography.
  local B, E = Driver.Bytes, Driver.Ed25519Pure
  local cases = {
    { "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
      "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", string.char(0x72),
      "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" ..
      "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00" },
    { "ec63885291d3f630cb1b5517c5cf941c7ea2e796399acf45dedde0323b983935",
      "c51904be720a71e102a330bd9b91f8a9acea5b5d54495686ffa7e55a4030a134",
      string.rep("Apple TV pair-verify ", 20),
      "a3c62b20387f01d271f29d4fa05269e2569e7973aab53dd6425354ed16be8904" ..
      "232ed89c7d968a854aaddb348a0267953ebdeadcb6a89134ab7eafb4b53f3b04" },
  }
  local function flip(s, i)
    return s:sub(1, i - 1) .. string.char((s:byte(i) + 1) % 256) .. s:sub(i + 1)
  end
  for n, c in ipairs(cases) do
    local seed, pub, msg, sig = B.from_hex(c[1]), B.from_hex(c[2]), c[3], B.from_hex(c[4])
    local label = "case " .. n .. ": "
    assert_eq(E.public_key_from_private(seed), pub, label .. "public key")
    assert_eq(E.sign_expanded(E.expand_private_key(seed), msg), sig, label .. "sign_expanded")
    assert_eq(E.verify(pub, sig, msg), true, label .. "verify")
    assert_eq(E.verify(pub, flip(sig, 1), msg), false, label .. "tampered R")
    assert_eq(E.verify(pub, flip(sig, 40), msg), false, label .. "tampered S")
    assert_eq(E.verify(pub, sig, msg .. "x"), false, label .. "wrong message")
    assert_eq(E.verify(B.from_hex(cases[3 - n][2]), sig, msg), false, label .. "wrong key")
    local bn = require("openssl").bn
    local L = bn.text(B.from_hex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"))
    local s_plus_l = bn.totext(bn.add(bn.text(sig:sub(33):reverse()), L))
    s_plus_l = (string.rep("\0", 32 - #s_plus_l) .. s_plus_l):reverse()
    assert_eq(E.verify(pub, sig:sub(1, 32) .. s_plus_l, msg), false, label .. "non-canonical S")
  end
end

function tests.chacha20_poly1305_matches_rfc8439_aead_vector()
  local B = Driver.Bytes
  local key = B.from_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
  local nonce = B.from_hex("070000004041424344454647")
  local aad = B.from_hex("50515253c0c1c2c3c4c5c6c7")
  local pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip " ..
    "for the future, sunscreen would be it."
  local sealed = Driver.OpenSSLCrypto._chacha20_poly1305_encrypt(key, nonce, pt, aad)
  assert_eq(B.hex(sealed):sub(1, 32), "d31a8d34648e60db7b86afbc53ef7ec2", "ciphertext head")
  assert_eq(B.hex(sealed):sub(-32), "1ae10b594f09e26a7e902ecbd0600691", "tag")
  assert_eq(Driver.OpenSSLCrypto._chacha20_poly1305_decrypt(key, nonce, sealed, aad), pt, "round trip")
end

local RFC8439_CHACHA20 = {
  key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  nonce = "000000000000004a00000000",
  pt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip " ..
    "for the future, sunscreen would be it.",
  ct = "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b" ..
    "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8" ..
    "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736" ..
    "5af90bbf74a35be6b40b8eedf2785e42874d",
}

local function with_chacha_backend(openssl_module, fn)
  local C = Driver.ChaCha20Poly1305Pure
  local saved_native, saved_tag, saved_min = C._native, C._tag, C.NATIVE_TAG_MIN_BYTES
  local saved_module = package.loaded.openssl
  if openssl_module ~= nil then package.loaded.openssl = openssl_module end
  C._native, C._tag = nil, nil
  local ok, err = pcall(fn, C)
  C._native, C._tag, C.NATIVE_TAG_MIN_BYTES = saved_native, saved_tag, saved_min
  package.loaded.openssl = saved_module
  if not ok then error(err, 0) end
end

local function assert_rfc8439_chacha20(C, label)
  local B = Driver.Bytes
  local v = RFC8439_CHACHA20
  local key, nonce = B.from_hex(v.key), B.from_hex(v.nonce)
  assert_eq(B.hex(C.chacha20(key, nonce, 1, v.pt)), v.ct, label .. " ChaCha20")
  assert_eq(C.chacha20(key, nonce, 1, B.from_hex(v.ct)), v.pt, label .. " ChaCha20 inverse")
  assert_eq(C.chacha20(key, nonce, 1, ""), "", label .. " empty")
  tests.chacha20_poly1305_matches_rfc8439_aead_vector()
end

function tests.chacha20_lua_keystream_matches_rfc8439()
  local B = Driver.Bytes
  local v = RFC8439_CHACHA20
  local C = Driver.ChaCha20Poly1305Pure
  assert_eq(B.hex(C.chacha20_xor(B.from_hex(v.key), B.from_hex(v.nonce), 1, v.pt)), v.ct, "Lua ChaCha20")
  with_chacha_backend({}, function()
    assert_eq(C.keystream_backend(), "lua", "backend without openssl")
    assert_rfc8439_chacha20(C, "lua")
  end)
end

function tests.chacha20_native_keystream_passes_iv_as_counter_then_nonce()
  local C = Driver.ChaCha20Poly1305Pure
  local calls = 0
  local stub = { cipher = { encrypt = function(alg, data, key, iv)
    assert_eq(alg, "chacha20", "cipher name")
    assert_eq(#iv, 16, "iv length")
    calls = calls + 1
    local b1, b2, b3, b4 = iv:byte(1, 4)
    return C.chacha20_xor(key, iv:sub(5), b1 + b2 * 256 + b3 * 65536 + b4 * 16777216, data)
  end } }
  with_chacha_backend(stub, function()
    assert_eq(C.keystream_backend(), "native", "stub adopted")
    local before = calls
    assert_rfc8439_chacha20(C, "native stub")
    assert(calls > before, "native cipher used for frames")
  end)
end

function tests.chacha20_rejects_native_cipher_that_fails_known_answer()
  local C = Driver.ChaCha20Poly1305Pure
  local wrong = { cipher = { encrypt = function(_, data) return data end } }
  with_chacha_backend(wrong, function()
    assert_eq(C.keystream_backend(), "lua", "wrong keystream rejected")
    assert_rfc8439_chacha20(C, "rejected")
  end)
  local missing = { cipher = { encrypt = function() error("unsupported cipher") end } }
  with_chacha_backend(missing, function()
    assert_eq(C.keystream_backend(), "lua", "erroring cipher rejected")
  end)
end

function tests.chacha20_falls_back_when_native_call_fails_later()
  local C = Driver.ChaCha20Poly1305Pure
  local fail = false
  local stub = { cipher = { encrypt = function(_, data, key, iv)
    if fail then return nil, "boom" end
    return C.chacha20_xor(key, iv:sub(5), 1, data)
  end } }
  with_chacha_backend(stub, function()
    assert_eq(C.keystream_backend(), "native", "stub adopted")
    fail = true
    assert_rfc8439_chacha20(C, "fallback")
  end)
end

function tests.chacha20_real_openssl_keystream_is_native()
  with_chacha_backend(nil, function(C)
    assert(C.keystream_backend() == "native", "requires lua-openssl chacha20")
    assert_rfc8439_chacha20(C, "openssl")
  end)
end

-- Every shape the forged native tag must reproduce: aad/ct around block
-- boundaries, all-0xff blocks, and the lengths HAP and Companion actually use.
local function aead_tag_cases()
  local cases, seed = {}, 7
  local function byte() seed = (seed * 1103515245 + 12345) % 2147483648; return seed % 256 end
  local function blob(n, fill)
    local t = {}
    for i = 1, n do t[i] = string.char(fill or byte()) end
    return table.concat(t)
  end
  for _, alen in ipairs({ 0, 2, 4, 12, 16, 17 }) do
    for _, clen in ipairs({ 1, 15, 16, 17, 32, 33, 100, 1024, 2048, 4099 }) do
      cases[#cases + 1] = { key = blob(32), nonce = blob(12), aad = blob(alen), ct = blob(clen) }
      cases[#cases + 1] = { key = blob(32), nonce = blob(12), aad = blob(alen), ct = blob(clen, 255) }
    end
  end
  return cases
end

function tests.chacha20_poly1305_native_tag_matches_lua_poly1305()
  with_chacha_backend(nil, function(C)
    assert(C.tag_backend() == "native", "requires lua-openssl chacha20-poly1305")
    C.NATIVE_TAG_MIN_BYTES = 0
    local forged = 0
    for i, case in ipairs(aead_tag_cases()) do
      local want = C.auth_tag(case.key, case.nonce, case.ct, case.aad)
      local got = C._tag.tag(case.key, case.nonce, case.aad, case.ct)
      if got ~= nil then
        forged = forged + 1
        assert_eq(Driver.Bytes.hex(got), Driver.Bytes.hex(want), "forged tag case " .. i)
        assert_eq(C._tag.verify(case.key, case.nonce, case.aad, case.ct, want), true, "verify case " .. i)
        assert_eq(C._tag.verify(case.key, case.nonce, case.aad, case.ct, want:reverse()), false,
          "reject case " .. i)
      end
      local sealed = C.encrypt(case.key, case.nonce, case.ct, case.aad)
      assert_eq(C.decrypt(case.key, case.nonce, sealed, case.aad), case.ct, "round trip case " .. i)
      local tampered = sealed:sub(1, -2) .. string.char((sealed:byte(-1) + 1) % 256)
      assert(not pcall(C.decrypt, case.key, case.nonce, tampered, case.aad), "tamper rejected case " .. i)
    end
    assert(forged >= 100, "forged path exercised: " .. forged)
    tests.chacha20_poly1305_matches_rfc8439_aead_vector()
  end)
end

function tests.chacha20_poly1305_native_tag_needs_openssl_bn_and_aead()
  local stub = { cipher = { encrypt = function(_, data, key, iv)
    return Driver.ChaCha20Poly1305Pure.chacha20_xor(key, iv:sub(5), 1, data)
  end } }
  with_chacha_backend(stub, function(C)
    assert_eq(C.keystream_backend(), "native", "keystream stub adopted")
    assert_eq(C.tag_backend(), "lua", "no bn/aead in stub")
  end)
  with_chacha_backend({}, function(C)
    assert_eq(C.tag_backend(), "lua", "no openssl")
  end)
end

function tests.chacha20_poly1305_survives_a_misbehaving_native_tag()
  with_chacha_backend({}, function(C)
    C.NATIVE_TAG_MIN_BYTES = 0
    local reference = {}
    for i, case in ipairs(aead_tag_cases()) do
      reference[i] = C.encrypt(case.key, case.nonce, case.ct, case.aad)
    end
    C._tag = {
      tag = function() return "short" end,
      verify = function() return false end,
    }
    for i, case in ipairs(aead_tag_cases()) do
      assert_eq(C.encrypt(case.key, case.nonce, case.ct, case.aad), reference[i], "bad tag ignored " .. i)
      assert_eq(C.decrypt(case.key, case.nonce, reference[i], case.aad), case.ct, "false reject rechecked " .. i)
    end
    C._tag = { tag = function() error("boom") end, verify = function() error("boom") end }
    local case = aead_tag_cases()[1]
    assert_eq(C.decrypt(case.key, case.nonce, reference[1], case.aad), case.ct, "erroring native falls back")
  end)
end

local ED25519_TEST2 = {
  seed = Driver.Bytes.from_hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"),
  pub = Driver.Bytes.from_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
  msg = string.char(0x72),
  sig = Driver.Bytes.from_hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" ..
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
}

local function flip_byte(s, i)
  return s:sub(1, i - 1) .. string.char((s:byte(i) + 1) % 256) .. s:sub(i + 1)
end

local function with_ed25519_backend(openssl_module, fn)
  local O = Driver.OpenSSLCrypto
  local saved_native, saved_module, saved_cache = O._ed25519_native, package.loaded.openssl, O.ed25519_private_key_cache
  if openssl_module ~= nil then package.loaded.openssl = openssl_module end
  O._ed25519_native, O.ed25519_private_key_cache = nil, {}
  local ok, err = pcall(fn, O)
  O._ed25519_native, package.loaded.openssl, O.ed25519_private_key_cache = saved_native, saved_module, saved_cache
  if not ok then error(err, 0) end
end

local function ed25519_stub_openssl(calls)
  local B = Driver.Bytes
  local pkcs8, spki = B.from_hex("302e020100300506032b657004220420"), B.from_hex("302a300506032b6570032100")
  local vectors = {
    { seed = ED25519_VECTOR_SEED, pub = ED25519_VECTOR_PUBLIC, msg = "", sig = ED25519_VECTOR_SIGNATURE },
    ED25519_TEST2,
  }
  return {
    pkey = { read = function(der, private, format)
      assert_eq(format, "der", "key format")
      calls.read = calls.read + 1
      for _, v in ipairs(vectors) do
        if private and der == pkcs8 .. v.seed or not private and der == spki .. v.pub then
          return { v = v, get_public = function(self)
            return { export = function(_, fmt)
              assert_eq(fmt, "der", "export format")
              return spki .. self.v.pub
            end }
          end }
        end
      end
      return nil, "unknown key"
    end },
    digest = {
      signInit = function(md, key)
        assert_eq(md, nil, "sign digest")
        return { sign = function(_, msg)
          calls.sign = calls.sign + 1
          return msg == key.v.msg and key.v.sig or string.rep("\0", 64)
        end }
      end,
      verifyInit = function(md, key)
        assert_eq(md, nil, "verify digest")
        return { verify = function(_, sig, msg)
          calls.verify = calls.verify + 1
          if sig == key.v.sig and msg == key.v.msg then return true end
        end }
      end,
    },
  }
end

local function seed_ed25519_cache(O, v)
  O.ed25519_private_key_cache[Driver.Bytes.hex(v.seed)] = { private_key = v.seed, public_key = v.pub, prefix = "" }
end

function tests.ed25519_native_backend_signs_and_verifies_through_der_keys()
  local calls = { read = 0, sign = 0, verify = 0 }
  local v = ED25519_TEST2
  with_ed25519_backend(ed25519_stub_openssl(calls), function(O)
    assert_eq(O.ed25519_backend(), "native", "stub adopted")
    seed_ed25519_cache(O, v)
    local reads, signs = calls.read, calls.sign
    assert_eq(O._sign_ed25519(v.seed, v.msg, v.pub), v.sig, "native sign")
    assert_eq(O.ed25519_sign(v.seed, v.msg), v.sig, "native sign again")
    assert_eq(calls.sign - signs, 2, "signed natively")
    assert_eq(calls.read - reads, 1, "private key imported once")
    reads = calls.read
    assert_eq(O._default_verify_ed25519(v.pub, v.sig, v.msg), true, "native verify")
    assert_eq(O._default_verify_ed25519(v.pub, flip_byte(v.sig, 40), v.msg), false, "tampered signature")
    assert_eq(O._default_verify_ed25519(v.pub, v.sig, v.msg .. "x"), false, "tampered message")
    assert_eq(calls.read - reads, 1, "peer key imported once")
  end)
end

function tests.ed25519_falls_back_to_lua_when_native_is_broken()
  local E = Driver.Ed25519Pure
  local calls = { read = 0, sign = 0, verify = 0 }
  local function stub(patch)
    local s = ed25519_stub_openssl(calls)
    patch(s)
    return s
  end
  local broken = {
    {},
    stub(function(s) s.pkey.read = function() error("not support ed25519!!!!") end end),
    stub(function(s) s.digest.signInit = function() return { sign = function() return ED25519_TEST2.sig end } end end),
    stub(function(s) s.digest.verifyInit = function() return { verify = function() return true end } end end),
    stub(function(s) s.digest.verifyInit = function() return { verify = function() return 1 end } end end),
  }
  for i, module in ipairs(broken) do
    with_ed25519_backend(module, function(O)
      assert_eq(O.ed25519_backend(), "lua", "broken stub " .. i .. " rejected")
    end)
  end

  local saved_sign, saved_verify = E.sign_expanded, E.verify
  local lua_calls = 0
  E.sign_expanded = function() lua_calls = lua_calls + 1; return "lua-sig" end
  E.verify = function() lua_calls = lua_calls + 1; return "lua-verify" end
  local fail = false
  local flaky = stub(function(s)
    local read = s.pkey.read
    s.pkey.read = function(...) if fail then error("boom") end return read(...) end
  end)
  local ok, err = pcall(with_ed25519_backend, flaky, function(O)
    assert_eq(O.ed25519_backend(), "native", "flaky stub adopted")
    seed_ed25519_cache(O, ED25519_TEST2)
    fail = true
    assert_eq(O._sign_ed25519(ED25519_TEST2.seed, "m"), "lua-sig", "sign falls back")
    assert_eq(O._default_verify_ed25519(ED25519_TEST2.pub, ED25519_TEST2.sig, "m"), "lua-verify", "verify falls back")
    assert_eq(lua_calls, 2, "Lua path used")
  end)
  E.sign_expanded, E.verify = saved_sign, saved_verify
  if not ok then error(err, 0) end
end

local function with_hmac_backend(openssl_module, fn)
  local O = Driver.OpenSSLCrypto
  local saved_native, saved_module = O._hmac_native, package.loaded.openssl
  if openssl_module ~= nil then package.loaded.openssl = openssl_module end
  O._hmac_native = nil
  local ok, err = pcall(fn, O)
  O._hmac_native, package.loaded.openssl = saved_native, saved_module
  if not ok then error(err, 0) end
end

local HMAC_SHA512_ANSWERS = {
  ["Jefe|what do ya want for nothing?"] = "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554" ..
    "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
  ["|data"] = "768c8b8791fd5a59d1cd1edb860054d746b181926b0551bcff4bd4e135f4bbc8" ..
    "9e395f9f250f8b582ebe92d3ff63dd401d3ab2af85790b24ecd92dce7466c16d",
  ["key|data"] = "3c5953a18f7303ec653ba170ae334fafa08e3846f2efe317b87efce82376253c" ..
    "b52a8c31ddcde5a3a2eee183c2b34cb91f85e64ddbc325f7692b199473579c58",
}

local function hmac_stub_openssl(state)
  return { hmac = { hmac = function(alg, data, key, raw)
    assert_eq(alg, "sha512", "hmac digest name")
    assert_eq(raw, true, "hmac asks for raw bytes")
    state.calls = state.calls + 1
    if state.fail then error("boom") end
    local hex = HMAC_SHA512_ANSWERS[key .. "|" .. data]
    return hex and Driver.Bytes.from_hex(hex) or string.rep("n", 64)
  end } }
end

function tests.hmac_native_backend_is_adopted_and_used()
  local state = { calls = 0 }
  with_hmac_backend(hmac_stub_openssl(state), function(O)
    assert_eq(O.hmac_backend(), "native", "stub adopted")
    local before = state.calls
    assert_eq(Driver.Bytes.hex(O.hmac_sha512("key", "data")), HMAC_SHA512_ANSWERS["key|data"], "native digest")
    assert_eq(state.calls, before + 1, "one native call per HMAC")
    O.hkdf_sha512("salt", "info", "ikm")
    assert_eq(state.calls, before + 3, "HKDF runs both HMACs natively")
  end)
end

function tests.hmac_rejects_native_backend_that_fails_known_answers()
  local B = Driver.Bytes
  local broken = {
    {},
    { hmac = {} },
    { hmac = { hmac = function() error("unsupported digest") end } },
    { hmac = { hmac = function(_, data, key)
      return HMAC_SHA512_ANSWERS[key .. "|" .. data] or string.rep("0", 128)
    end } },
    { hmac = { hmac = function(_, data, key)
      if key == "" then return string.rep("\0", 64) end
      return B.from_hex(HMAC_SHA512_ANSWERS[key .. "|" .. data])
    end } },
  }
  for i, module in ipairs(broken) do
    with_hmac_backend(module, function(O)
      assert_eq(O.hmac_backend(), "lua", "broken stub " .. i .. " rejected")
    end)
  end
end

function tests.hmac_falls_back_to_lua_when_native_call_fails()
  local state = { calls = 0 }
  with_hmac_backend(hmac_stub_openssl(state), function(O)
    assert_eq(O.hmac_backend(), "native", "stub adopted")
    state.fail = true
    with_crypto_self_test_sha512(function()
      assert_eq(Driver.Bytes.hex(O.hmac_sha512("key", "data")), HMAC_SHA512_ANSWERS["key|data"], "Lua digest")
    end)
  end)
end

function tests.hmac_real_openssl_backend_is_native_and_matches_lua()
  with_hmac_backend(nil, function(O)
    assert(O.hmac_backend() == "native", "requires lua-openssl hmac")
    local cases = {
      { "", "" }, { "key", "data" }, { string.rep("k", 128), "block-size key" },
      { string.rep("\255", 200), string.rep("long key ", 50) },
    }
    for n, c in ipairs(cases) do
      local native = O.hmac_sha512(c[1], c[2])
      O._hmac_native = false
      assert_eq(Driver.Bytes.hex(native), Driver.Bytes.hex(O.hmac_sha512(c[1], c[2])), "case " .. n)
      O._hmac_native = nil
    end
  end)
end

function tests.ed25519_real_openssl_backend_is_native()
  local B, E = Driver.Bytes, Driver.Ed25519Pure
  with_ed25519_backend(nil, function(O)
    assert(O.ed25519_backend() == "native", "requires lua-openssl Ed25519")
    local long = {
      seed = B.from_hex("ec63885291d3f630cb1b5517c5cf941c7ea2e796399acf45dedde0323b983935"),
      pub = B.from_hex("c51904be720a71e102a330bd9b91f8a9acea5b5d54495686ffa7e55a4030a134"),
      msg = string.rep("Apple TV pair-verify ", 20),
      sig = B.from_hex("a3c62b20387f01d271f29d4fa05269e2569e7973aab53dd6425354ed16be8904" ..
        "232ed89c7d968a854aaddb348a0267953ebdeadcb6a89134ab7eafb4b53f3b04"),
    }
    local cases = {
      { seed = ED25519_VECTOR_SEED, pub = ED25519_VECTOR_PUBLIC, msg = "", sig = ED25519_VECTOR_SIGNATURE },
      ED25519_TEST2, long,
    }
    for n, v in ipairs(cases) do
      local label = "case " .. n .. ": "
      assert_eq(B.hex(O._sign_ed25519(v.seed, v.msg, v.pub)), B.hex(v.sig), label .. "sign")
      assert_eq(O._sign_ed25519(v.seed, v.msg), E.sign_expanded(E.expand_private_key(v.seed, v.pub), v.msg), label .. "matches Lua")
      assert_eq(O._default_verify_ed25519(v.pub, v.sig, v.msg), true, label .. "verify")
      assert_eq(O._default_verify_ed25519(v.pub, flip_byte(v.sig, 1), v.msg), false, label .. "tampered R")
      assert_eq(O._default_verify_ed25519(v.pub, flip_byte(v.sig, 40), v.msg), false, label .. "tampered S")
      assert_eq(O._default_verify_ed25519(v.pub, v.sig, v.msg .. "x"), false, label .. "wrong message")
      assert_eq(O._default_verify_ed25519(cases[n % 3 + 1].pub, v.sig, v.msg), false, label .. "wrong key")
      assert_eq(O._default_verify_ed25519(v.pub, v.sig:sub(1, 63), v.msg), false, label .. "short signature")
    end
  end)
end

local function with_x25519_backend(openssl_module, fn)
  local O = Driver.OpenSSLCrypto
  local saved_native, saved_module = O._x25519_native, package.loaded.openssl
  if openssl_module ~= nil then package.loaded.openssl = openssl_module end
  O._x25519_native = nil
  local ok, err = pcall(fn, O)
  O._x25519_native, package.loaded.openssl = saved_native, saved_module
  if not ok then error(err, 0) end
end

local function x25519_peers()
  local B, X = Driver.Bytes, Driver.X25519Pure
  local peers, seed = {
    B.from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
    X.BASE_POINT,
    string.char(2) .. string.rep("\0", 31),
    string.rep("\0", 32), string.char(1) .. string.rep("\0", 31),
    string.rep("\255", 32),
  }, 99
  local function blob()
    local t = {}
    for i = 1, 32 do seed = (seed * 1103515245 + 12345) % 2147483648; t[i] = string.char(seed % 256) end
    return table.concat(t)
  end
  for _ = 1, 12 do
    peers[#peers + 1] = X.mul(blob(), X.BASE_POINT)
    peers[#peers + 1] = blob()
  end
  return peers, blob
end

function tests.x25519_native_keygen_and_shared_secret_match_the_ladder()
  local B, X = Driver.Bytes, Driver.X25519Pure
  with_x25519_backend(nil, function(O)
    assert(O.x25519_backend() == "native+native", "requires lua-openssl X25519 routes")
    local alice = B.from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    local bob = B.from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    local shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    assert_eq(B.hex(O._derive_x25519(alice, X.mul(bob, X.BASE_POINT))), shared, "RFC 7748 alice")
    assert_eq(B.hex(O._derive_x25519(bob, X.mul(alice, X.BASE_POINT))), shared, "RFC 7748 bob")
    local peers, blob = x25519_peers()
    for i = 1, 8 do
      local pair = O.generate_x25519_keypair()
      assert_eq(pair.public_key, X.mul(pair.private_key, X.BASE_POINT), "keypair " .. i)
      local k = i <= 4 and pair.private_key or blob()
      for n, peer in ipairs(peers) do
        assert_eq(B.hex(O._derive_x25519(k, peer)), B.hex(X.mul(k, peer)), "key " .. i .. " peer " .. n)
      end
    end
  end)
end

function tests.x25519_native_routes_need_openssl_pkey()
  with_x25519_backend({}, function(O)
    assert_eq(O.x25519_backend(), "lua+lua", "no openssl")
  end)
  local broken = { pkey = { read = function() error("unsupported") end, derive = function() error("no") end } }
  with_x25519_backend(broken, function(O)
    assert_eq(O.x25519_backend(), "lua+lua", "pkey that cannot import")
  end)
end

function tests.x25519_falls_back_when_native_misbehaves()
  local X = Driver.X25519Pure
  with_x25519_backend({}, function(O)
    O._x25519_native = {
      keygen = function() return { private_key = "short", public_key = "bad" } end,
      shared = function() error("boom") end,
    }
    local pair = O.generate_x25519_keypair()
    assert_eq(#pair.private_key, 32, "ladder keypair")
    assert_eq(pair.public_key, X.mul(pair.private_key, X.BASE_POINT), "ladder public key")
    local peers = x25519_peers()
    assert_eq(O._derive_x25519(pair.private_key, peers[1]), X.mul(pair.private_key, peers[1]), "ladder shared")
    O._x25519_native = { shared = function() return nil end }
    assert_eq(O._derive_x25519(pair.private_key, peers[3]), X.mul(pair.private_key, peers[3]), "twist via ladder")
  end)
end

local function with_pure_curves_forbidden(fn)
  local X, E = Driver.X25519Pure, Driver.Ed25519Pure
  local saved = { X.mul, E.public_key_from_private, E.sign_expanded, E.verify }
  local function forbidden(name) return function() error(name .. " should not run", 2) end end
  X.mul, E.public_key_from_private = forbidden("X25519Pure.mul"), forbidden("Ed25519Pure.public_key_from_private")
  E.sign_expanded, E.verify = forbidden("Ed25519Pure.sign_expanded"),
    forbidden("Ed25519Pure.verify")
  local ok, err = pcall(fn)
  X.mul, E.public_key_from_private, E.sign_expanded, E.verify = saved[1], saved[2], saved[3], saved[4]
  if not ok then error(err, 0) end
end

local function run_self_test(O)
  local saved = O.self_tested
  O.self_tested = false
  local ok, result = pcall(O.self_test)
  O.self_tested = saved
  if not ok then error(result, 0) end
  return result
end

function tests.self_test_checks_the_native_paths_without_the_pure_fallbacks()
  with_x25519_backend(nil, function(O)
    with_ed25519_backend(nil, function()
      assert(O.x25519_backend() == "native+native" and O.ed25519_backend() == "native",
        "requires lua-openssl native curves")
      with_pure_curves_forbidden(function()
        assert_eq(run_self_test(O), true, "self test on native paths")
      end)
    end)
  end)
end

function tests.self_test_checks_the_lua_paths_when_native_is_unavailable()
  local O = Driver.OpenSSLCrypto
  assert(pcall(require, "openssl"), "requires lua-openssl for the bn ladder")
  local saved_x, saved_ed, saved_cache = O._x25519_native, O._ed25519_native, O.ed25519_private_key_cache
  O._x25519_native, O._ed25519_native, O.ed25519_private_key_cache = false, false, {}
  local ok, err = pcall(function()
    assert_eq(O.x25519_backend(), "lua+lua", "x25519 forced to Lua")
    assert_eq(O.ed25519_backend(), "lua", "ed25519 forced to Lua")
    assert_eq(run_self_test(O), true, "self test on Lua paths")
  end)
  O._x25519_native, O._ed25519_native, O.ed25519_private_key_cache = saved_x, saved_ed, saved_cache
  if not ok then error(err, 0) end
end

function tests.x25519_probe_uses_known_answers_not_the_ladder()
  with_x25519_backend(nil, function(O)
    with_pure_curves_forbidden(function()
      assert(O.x25519_backend() == "native+native", "requires lua-openssl X25519 routes")
    end)
  end)
end

function tests.ed25519_key_expansion_takes_the_public_key_from_native()
  local E = Driver.Ed25519Pure
  local seed = Driver.Bytes.from_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
  with_ed25519_backend(nil, function(O)
    assert(O.ed25519_backend() == "native", "requires lua-openssl Ed25519")
    local native, calls = O._ed25519_native, 0
    local original = native.public_key
    native.public_key = function(s) calls = calls + 1; return original(s) end
    local expanded = O._expanded_ed25519_private_key(seed)
    native.public_key = original
    assert_eq(calls, 1, "native public key used")
    assert_eq(expanded.public_key, E.public_key_from_private(seed), "matches the bn derivation")
    assert_eq(O._expanded_ed25519_private_key(seed), expanded, "cached")

    O.ed25519_private_key_cache = {}
    native.public_key = function() error("boom") end
    local fallback = O._expanded_ed25519_private_key(seed)
    native.public_key = original
    assert_eq(fallback.public_key, expanded.public_key, "bn fallback when native fails")
  end)
end

function tests.openssl_random_bytes_reuses_one_urandom_handle()
  local O = Driver.OpenSSLCrypto
  local saved_openssl, saved_handle = O.openssl, O._urandom
  O.openssl, O._urandom = {}, nil
  local ok, err = pcall(function()
    local a, b = O.random_bytes(32), O.random_bytes(32)
    assert_eq(#a, 32, "first length")
    assert_eq(#b, 32, "second length")
    assert(a ~= b, "fresh bytes each call")
    local handle = O._urandom
    assert(handle ~= nil, "handle kept open")
    assert_eq(#O.random_bytes(4096), 4096, "large read")
    assert_eq(O.random_bytes(0), "", "empty read")
    assert(O._urandom == handle, "same handle reused")
    handle:close()
    assert_eq(#O.random_bytes(16), 16, "recovers from a closed handle")
    assert(O._urandom ~= handle, "handle reopened")
  end)
  if O._urandom then O._urandom:close() end
  O.openssl, O._urandom = saved_openssl, saved_handle
  if not ok then error(err, 0) end
end

function tests.crypto_random_bytes_requires_provider()
  local old = Driver.Crypto.provider
  Driver.Crypto.provider = nil
  local ok, err = pcall(Driver.Crypto.random_bytes, 16)
  Driver.Crypto.provider = old
  assert(not ok and tostring(err):find("random_bytes"), "no math.random fallback: " .. tostring(err))
end

function tests.opack_array_encode_decode()
  local arr = Driver.OPACK.array({1, "hello", true})
  local encoded = Driver.OPACK.encode(arr)
  assert_eq(encoded:byte(1), 0xD3, "array tag for 3 elements")

  local decoded = Driver.OPACK.decode(encoded)
  assert(type(decoded) == "table", "decoded array is a table")
  assert_eq(#decoded, 3, "decoded array length")
  assert_eq(decoded[1], 1, "array element 1")
  assert_eq(decoded[2], "hello", "array element 2")
  assert_eq(decoded[3], true, "array element 3")

  local empty = Driver.OPACK.encode(Driver.OPACK.array({}))
  assert_eq(empty:byte(1), 0xD0, "empty array tag")
  local decoded_empty = Driver.OPACK.decode(empty)
  assert_eq(#decoded_empty, 0, "decoded empty array length")

  local dict_with_array = Driver.OPACK.dict({
    { "apps", Driver.OPACK.array({"com.netflix.Netflix", "com.apple.TVShows"}) },
  })
  local enc2 = Driver.OPACK.encode(dict_with_array)
  local dec2 = Driver.OPACK.decode(enc2)
  assert(type(dec2) == "table", "dict decoded")
  assert(type(dec2.apps) == "table", "apps field is array")
  assert_eq(#dec2.apps, 2, "apps array length")
  assert_eq(dec2.apps[1], "com.netflix.Netflix", "apps[1]")
end

function tests.opack_object_references_decode()
  local encoded = "\xe2" .. "\x43" .. "_pd" .. "\xa0" .. "\x44" .. "copy" .. "\xa0"
  local decoded = Driver.OPACK.decode(encoded)
  assert_eq(decoded._pd, "_pd", "short object reference")
  assert_eq(decoded.copy, "_pd", "second object reference")
end

function tests.opack_references_keep_types_distinct_and_positions_stable()
  local O, B = Driver.OPACK, Driver.Bytes
  local encoded = B.from_hex("d7" .. "426162" .. "726162" .. "312c01" .. "426162" .. "a0a1a2")
  local d = O.decode(encoded)
  assert_eq(d[1], "ab", "string literal")
  assert_eq(d[2].data, "ab", "bytes literal with the same content")
  assert_eq(d[3], 300, "int literal")
  assert_eq(d[4], "ab", "duplicate literal")
  assert_eq(d[5], "ab", "ref 0 is the string")
  assert_eq(d[6].__opack_type, "bytes", "ref 1 stays bytes, not the equal string")
  assert_eq(d[7], 300, "ref 2 is the int")

  local parts, values = { "df" }, {}
  for i = 1, 40 do
    values[i] = string.format("s%02d", i)
    parts[#parts + 1] = "43" .. B.hex(values[i])
  end
  parts[#parts + 1] = "c127" .. "c121" .. "a5" .. "03"
  local refs = O.decode(B.from_hex(table.concat(parts)))
  assert_eq(refs[41], "s40", "C1 ref 39")
  assert_eq(refs[42], "s34", "C1 ref 33")
  assert_eq(refs[43], "s06", "short ref 5")
end

function tests.opack_encoder_reuses_values_by_position()
  local O, B = Driver.OPACK, Driver.Bytes
  assert_eq(B.hex(O.encode(O.array({ "ab", "cd", "ab", "cd" }))), "d4426162426364a0a1", "short refs")
  local values = {}
  for i = 1, 40 do values[i] = string.format("s%02d", i) end
  values[41], values[42] = "s40", "s01"
  local encoded = O.encode(O.array(values))
  assert_eq(B.hex(encoded:sub(-4)), "c127a003", "C1 ref past 33 slots, short ref, end marker")
  local round = O.decode(encoded)
  for i = 1, 42 do assert_eq(round[i], values[i], "round trip " .. i) end
end

function tests.opack_encoder_leaves_containers_out_of_object_table()
  local O, B = Driver.OPACK, Driver.Bytes
  -- Expected bytes decode to the input under pyatv's unpack. pyatv's pack instead
  -- emits a7 for the second [1, 2] and aa for "later", which its unpack rejects.
  local encoded = O.encode(O.dict({
    { "a", O.dict({ { "k", "v" } }) },
    { "b", O.dict({ { "k", "v" } }) },
    { "c", O.array({ 1, 2 }) },
    { "d", O.array({ 1, 2 }) },
    { "e", "later" },
    { "f", "later" },
  }))
  assert_eq(B.hex(encoded),
    "e64161e1416b41764162e1a1a24163d2090a4164d2090a4165456c617465724166a7", "container bytes")
  local d = O.decode(encoded)
  assert_eq(d.a.k, "v", "first dict")
  assert_eq(d.b.k, "v", "repeated dict")
  assert_eq(d.c[2], 2, "first array")
  assert_eq(d.d[1] + d.d[2], 3, "repeated array")
  assert_eq(d.f, "later", "reference after containers")
end

function tests.opack_duplicate_literals_do_not_shift_object_references()
  local encoded = "\xd4" .. "\x41a" .. "\x41a" .. "\x41b" .. "\xa1"
  local decoded = Driver.OPACK.decode(encoded)
  assert_eq(decoded[1], "a", "first literal")
  assert_eq(decoded[2], "a", "duplicate literal")
  assert_eq(decoded[3], "b", "second unique literal")
  assert_eq(decoded[4], "b", "reference indexes unique object table")
end

function tests.opack_uuid_nil_and_endless_dict_decode()
  local uuid_bytes = Driver.Bytes.from_hex("00112233445566778899aabbccddeeff")
  local encoded_uuid = "\x05" .. uuid_bytes
  assert_eq(Driver.OPACK.decode(encoded_uuid), "00112233-4455-6677-8899-aabbccddeeff", "uuid marker")

  local encoded = "\xef" ..
    "\x44" .. "none" .. "\x04" ..
    "\x44" .. "uuid" .. encoded_uuid ..
    "\x03"
  local decoded = Driver.OPACK.decode(encoded)
  assert_eq(decoded.none, nil, "nil marker")
  assert_eq(decoded.uuid, "00112233-4455-6677-8899-aabbccddeeff", "uuid in endless dict")
end

function tests.opack_float_decode()
  local decoded32 = Driver.OPACK.decode("\x35\x00\x00\xc0\x3f")
  assert(math.abs(decoded32 - 1.5) < 0.000001, "float32 marker")

  local decoded64 = Driver.OPACK.decode("\x36\x00\x00\x00\x00\x00\x00\x02\xc0")
  assert(math.abs(decoded64 + 2.25) < 0.000001, "float64 marker")

  local encoded = "\xd2" .. "\x35\x00\x00\x20\x40" .. "\xa0"
  local decoded = Driver.OPACK.decode(encoded)
  assert(math.abs(decoded[1] - 2.5) < 0.000001, "float32 in array")
  assert_eq(decoded[2], decoded[1], "float object reference")
end

function tests.pair_setup_m1_to_m6_with_mock_crypto()
  local FAKE_PRIVATE = string.rep("\xAB", 32)
  local FAKE_PUBLIC  = string.rep("\xCD", 32)
  local FAKE_A      = string.rep("\xAA", 384)
  local FAKE_K      = string.rep("\xBB", 64)
  local FAKE_M1     = string.rep("\xCC", 64)
  local FAKE_SIG    = string.rep("\xDD", 64)
  local FAKE_SALT   = string.rep("\x01", 16)
  local FAKE_B      = string.rep("\x02", 384)
  local FAKE_M2     = string.rep("\x03", 64)

  local writes = {}
  local states = {}
  local pair_setup_nonces = {}
  local transport = { Write = function(_, d) writes[#writes + 1] = d end }

  local orig_compute_x            = Driver.SRP.compute_x
  local orig_compute_A            = Driver.SRP.compute_A
  local orig_compute_u            = Driver.SRP.compute_u
  local orig_compute_session_key  = Driver.SRP.compute_session_key
  local orig_compute_M1           = Driver.SRP.compute_M1
  local orig_verify_M2            = Driver.SRP.verify_M2
  Driver.SRP.compute_x            = function() return require("openssl").bn.text(string.rep("\x42", 64)) end
  Driver.SRP.compute_A            = function() return FAKE_A end
  Driver.SRP.compute_u            = function() return require("openssl").bn.text(string.rep("\x43", 64)) end
  Driver.SRP.compute_session_key  = function() return FAKE_K end
  Driver.SRP.compute_M1           = function() return FAKE_M1 end
  Driver.SRP.verify_M2            = function() return true end

  local fake_crypto = {
    generate_ed25519_keypair = function()
      return { private_key = FAKE_PRIVATE, public_key = FAKE_PUBLIC }
    end,
    random_bytes = function(n) return string.rep("\x42", n) end,
    hkdf_sha512 = function(_, info, _)
      return string.rep("\xEE", 32)
    end,
    ed25519_sign = function(_, _) return FAKE_SIG end,
    encrypt = function(_, plaintext, _, nonce)
      pair_setup_nonces[#pair_setup_nonces + 1] = Driver.Bytes.hex(nonce)
      assert_eq(nonce, string.rep("\0", 4) .. "PS-Msg05", "M5 HAP nonce")
      return plaintext .. string.rep("\0", 16)
    end,
    decrypt = function(_, ciphertext, _, nonce)
      pair_setup_nonces[#pair_setup_nonces + 1] = Driver.Bytes.hex(nonce)
      assert_eq(nonce, string.rep("\0", 4) .. "PS-Msg06", "M6 HAP nonce")
      return ciphertext:sub(1, #ciphertext - 16)
    end,
  }

  local client = Driver.CompanionClient.new({
    transport = transport,
    crypto = fake_crypto,
    on_state = function(s) states[#states + 1] = s end,
  })

  client:connect("127.0.0.1", 49153)
  client:start_pair_setup()
  assert_eq(client.state, "PAIR_SETUP_M1_SENT", "state after M1")
  assert(writes[1] ~= nil, "M1 frame written")
  local m1_frame = Driver.CompanionFrame.try_decode(writes[1])
  assert_eq(m1_frame.frame_type, Driver.CompanionFrame.PS_START, "M1 is PS_START")

  local m2_tlv = Driver.TLV8.encode_ordered({
    { 6, string.char(0x02) },
    { 2, FAKE_SALT },
    { 3, FAKE_B },
  })
  local m2_payload = Driver.OPACK.encode(Driver.OPACK.dict({ { "_pd", Driver.OPACK.bytes(m2_tlv) } }))
  client:receive(Driver.CompanionFrame.encode(Driver.CompanionFrame.PS_NEXT, m2_payload))
  assert_eq(client.state, "PAIR_SETUP_AWAITING_PIN", "state after M2")

  client:pair_setup_submit_pin("1234")
  assert_eq(client.state, "PAIR_SETUP_M3_SENT", "state after M3")
  local m3_frame = Driver.CompanionFrame.try_decode(writes[2])
  assert_eq(m3_frame.frame_type, Driver.CompanionFrame.PS_NEXT, "M3 is PS_NEXT")
  local m3_tlv = Driver.PairVerify.decode_pairing_data(m3_frame.payload)
  assert_eq(m3_tlv[6], string.char(0x03), "M3 seq=3")
  assert_eq(m3_tlv[3], FAKE_A, "M3 contains A")
  assert_eq(m3_tlv[4], FAKE_M1, "M3 contains M1 proof")

  local m4_tlv = Driver.TLV8.encode_ordered({
    { 6, string.char(0x04) },
    { 4, FAKE_M2 },
  })
  local m4_payload = Driver.OPACK.encode(Driver.OPACK.dict({ { "_pd", Driver.OPACK.bytes(m4_tlv) } }))
  client:receive(Driver.CompanionFrame.encode(Driver.CompanionFrame.PS_NEXT, m4_payload))
  assert_eq(client.state, "PAIR_SETUP_M5_SENT", "state after M4→M5")
  local m5_frame = Driver.CompanionFrame.try_decode(writes[3])
  assert_eq(m5_frame.frame_type, Driver.CompanionFrame.PS_NEXT, "M5 is PS_NEXT")
  local m5_tlv = Driver.PairVerify.decode_pairing_data(m5_frame.payload)
  assert_eq(m5_tlv[6], string.char(0x05), "M5 seq=5")
  assert(m5_tlv[5] ~= nil, "M5 contains encrypted data")

  local FAKE_ATV_ID   = "atv-device-id-bytes"
  local FAKE_ATV_LTPK = string.rep("\xFF", 32)
  local inner_tlv = Driver.TLV8.encode_ordered({
    { 1, FAKE_ATV_ID },
    { 3, FAKE_ATV_LTPK },
    { 10, FAKE_SIG },
  })
  local m6_encrypted = inner_tlv .. string.rep("\0", 16)
  local m6_tlv = Driver.TLV8.encode_ordered({
    { 6, string.char(0x06) },
    { 5, m6_encrypted },
  })
  local m6_payload = Driver.OPACK.encode(Driver.OPACK.dict({ { "_pd", Driver.OPACK.bytes(m6_tlv) } }))
  client:receive(Driver.CompanionFrame.encode(Driver.CompanionFrame.PS_NEXT, m6_payload))
  assert_eq(client.state, "PAIR_SETUP_COMPLETE", "state after M6")
  assert(client.credentials ~= nil, "credentials stored after pairing")
  assert_eq(Driver.Bytes.hex(client.credentials.ltpk), Driver.Bytes.hex(FAKE_ATV_LTPK), "ltpk matches ATV public key")
  assert_eq(pair_setup_nonces[1], "0000000050532d4d73673035", "recorded PS-Msg05 nonce")
  assert_eq(pair_setup_nonces[2], "0000000050532d4d73673036", "recorded PS-Msg06 nonce")

  Driver.SRP.compute_x           = orig_compute_x
  Driver.SRP.compute_A           = orig_compute_A
  Driver.SRP.compute_u           = orig_compute_u
  Driver.SRP.compute_session_key = orig_compute_session_key
  Driver.SRP.compute_M1          = orig_compute_M1
  Driver.SRP.verify_M2           = orig_verify_M2
end

local function with_msp_c4(body)
  local Companion, C4Driver, MiniApps = Driver.Companion, Driver.C4Driver, Driver.C4MiniApps
  local MSP = C4Driver.MSP
  local saved = {
    np = Companion.now_playing, app = Companion.current_app, ps = Companion.playback_state,
    pps = Companion.proxy_play_state, key = Companion.media_info_key, item = Companion.announced_item,
    attention = Companion.attention_state, rows = Companion.app_list_rows, client = Companion.client,
    sources = MiniApps.room_sources, msp_key = MSP.key, state = Driver.state, launch = C4Driver.launch_app,
    remote = C4Driver.remote_button_action, connect = C4Driver.connect_companion,
    monitor = C4Driver.ensure_airplay_monitor_for_room, miniapp = MiniApps.handle_proxy_command,
    save = Driver.Storage.save,
  }
  local env = { proxy = {}, device = {}, events = {}, urls = {}, variables = { [12] = 999 } }
  C4 = {
    GetCapability = function(_, name) return name == "apple_tv_media_service" and "True" or nil end,
    GetDeviceID = function() return 1150 end,
    GetDriverFileName = function() return "appleTV.c4z" end,
    GetBoundConsumerDevices = function(_, id, binding)
      if id ~= 1150 then return {} end
      return binding == 5001 and { [201] = "Apple TV" } or binding == 5002 and { [202] = "Switcher" }
        or binding == 5003 and { [203] = "Apple TV Direct" } or {}
    end,
    GetDeviceVariable = function(_, room, var) return var == 1000 and env.variables[room] or nil end,
    Base64Encode = function(_, s) return "b64:" .. s end,
    ParseXml = function(_, xml)
      local nodes = {}
      for name, value in xml:gmatch('<arg name="([^"]+)">(.-)</arg>') do
        nodes[#nodes + 1] = { Attributes = { name = name }, Value = value }
      end
      return { ChildNodes = nodes }
    end,
    SendToProxy = function(_, binding, command, params)
      local copy = {}
      for k, v in pairs(params or {}) do copy[k] = v end
      env.proxy[#env.proxy + 1] = { binding = binding, command = command, params = copy }
    end,
    SendToDevice = function(_, id, command, params) env.device[#env.device + 1] = { id, command, params } end,
    FireEvent = function(_, name) env.events[#env.events + 1] = name end,
    urlGet = function(_, url, _, _, callback) env.urls[#env.urls + 1] = { url = url, callback = callback } end,
  }
  Properties = {}
  Companion.now_playing, Companion.current_app = {}, { identifier = "com.netflix.Netflix", name = "Netflix" }
  Companion.playback_state, Companion.proxy_play_state, Companion.attention_state = nil, nil, nil
  Companion.media_info_key, Companion.announced_item, Companion.client = nil, nil, nil
  MiniApps.room_sources = { [11] = 201, [12] = 999, [13] = 202 }
  MSP.key, MSP.icon_queue, MSP.icon_queued, MSP.icon_missing, MSP.icon_busy = nil, {}, {}, {}, nil
  Driver.state = { app_icons = {} }
  C4Driver.connect_companion = function() env.connected = true end
  C4Driver.ensure_airplay_monitor_for_room = function() end

  local function sent(command, binding)
    local out = {}
    for _, s in ipairs(env.proxy) do
      if s.command == command and (binding == nil or s.binding == binding) then out[#out + 1] = s end
    end
    return out
  end
  local function events(name)
    local out = {}
    for _, s in ipairs(sent("SEND_EVENT")) do
      if s.params.NAME == name then out[#out + 1] = s.params end
    end
    return out
  end

  local ok, err = pcall(body, env, sent, events)
  Companion.now_playing, Companion.current_app, Companion.playback_state = saved.np, saved.app, saved.ps
  Companion.proxy_play_state, Companion.media_info_key, Companion.announced_item = saved.pps, saved.key, saved.item
  Companion.attention_state, Companion.app_list_rows, Companion.client = saved.attention, saved.rows, saved.client
  MiniApps.room_sources, MSP.key, Driver.state = saved.sources, saved.msp_key, saved.state
  MSP.icon_queue, MSP.icon_queued, MSP.icon_missing, MSP.icon_busy = {}, {}, {}, nil
  C4Driver.launch_app, C4Driver.remote_button_action = saved.launch, saved.remote
  C4Driver.connect_companion, C4Driver.ensure_airplay_monitor_for_room = saved.connect, saved.monitor
  MiniApps.handle_proxy_command, Driver.Storage.save = saved.miniapp, saved.save
  if not ok then error(err, 0) end
end

local function with_auto_room_off(body)
  with_msp_c4(function(env)
    local driver, companion, mini = Driver.C4Driver, Driver.Companion, Driver.C4MiniApps
    local set, cancel, connected = SetTimer, CancelTimer, companion.session_connected
    local timers = {}
    SetTimer = function(name, ms, callback)
      timers[name] = { ms = ms, fire = callback }
      return timers[name]
    end
    CancelTimer = function(name) timers[name] = nil end
    driver.auto_room_off.reset()
    driver.MSP.forget_lookups()
    companion.session_connected = true
    env.variables[11], env.variables[13] = 201, 202
    function env.timer(room) return timers["AppleTV_auto_room_off_" .. room] end
    function env.next_event() env.timer("events").fire() end
    function env.select(room, source)
      env.variables[room], mini.room_sources[room] = source, source
      driver.MSP.room_source_changed(room, source)
    end
    function env.setting(name, value)
      Properties[name] = value
      OnPropertyChanged(name)
    end
    local ok, err = pcall(body, env, driver, driver.set_attention_state)
    driver.auto_room_off.reset()
    companion.session_connected = connected
    SetTimer, CancelTimer = set, cancel
    if not ok then error(err, 0) end
  end)
end

function tests.auto_room_off_tracks_each_room_and_checks_live_source()
  with_auto_room_off(function(env, driver, display)
    display(2)
    assert_eq(env.timer(11), nil, "disabled by default")
    env.setting("Auto Room Off", "Screensaver")
    local first = env.timer(11)
    assert_eq(first.ms, 900000, "default fifteen minutes")
    assert_eq(env.timer(12), nil, "unrelated room")
    assert_eq(driver.variables.AUTO_ROOM_OFF_PENDING, "1")
    assert_eq(env.events[#env.events], "Auto Room Off Countdown Started")
    display(2)
    env.select(11, 201)
    assert_eq(env.timer(11), first, "duplicate reports preserve deadline")
    env.select(11, 999)
    assert_eq(env.timer(11), nil)
    assert_eq(env.events[#env.events], "Auto Room Off Countdown Cancelled")
    env.select(11, 201)
    first.fire()
    assert_eq(#env.device, 0, "stale callback after reselect")
    env.variables[11] = 999
    env.timer(11).fire()
    assert_eq(#env.device, 0, "source changed before listener ran")
    assert_eq(driver.variables.AUTO_ROOM_OFF_PENDING, "1", "second room pending")
    local second = env.timer(13)
    second.fire()
    second.fire()
    assert_eq(#env.device, 1)
    assert_eq(env.device[1][1], 13)
    assert_eq(env.device[1][2], "ROOM_OFF")
    assert_eq(driver.variables.AUTO_ROOM_OFF_PENDING, "0")
    assert_eq(env.events[#env.events], "Auto Room Off Triggered")
  end)
end

function tests.auto_room_off_changes_state_and_requires_fresh_session_feedback()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off", "Screensaver or Asleep")
    env.setting("Asleep Room Off Delay", "3")
    display(2)
    local old = env.timer(11)
    display(1)
    assert_eq(env.timer(11).ms, 180000)
    old.fire()
    display(3)
    assert_eq(env.timer(11), nil, "awake cancels")
    display(2)
    driver.note_companion_session("DISCONNECTED")
    assert_eq(env.timer(11), nil)
    driver.note_companion_session("SESSION_ACTIVE")
    env.select(11, 201)
    assert_eq(env.timer(11), nil, "stale screensaver ignored")
    display(2)
    assert(env.timer(11), "same state freshly reported")
    env.setting("Screensaver Room Off Delay", "5")
    assert_eq(env.timer(11).ms, 300000)
    ExecuteCommand("Cancel Auto Room Off", {})
    driver.auto_room_off.refresh()
    display(2)
    assert_eq(env.timer(11), nil, "manual cancellation survives refresh")
    assert_eq(driver.variables.AUTO_ROOM_OFF_PENDING, "0")
    display(4)
    display(2)
    assert(env.timer(11))
    env.setting("Auto Room Off", "Disabled")
    assert_eq(env.timer(11), nil)
    assert_eq(#env.device, 0)
  end)
end

function tests.auto_room_off_event_only_leaves_room_and_apple_tv_on()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off Action", "Event Only")
    env.setting("Auto Room Off", "Screensaver")
    display(2)
    env.timer(11).fire()
    assert_eq(env.events[#env.events], "Auto Room Off Triggered")
    assert_eq(driver.variables.AUTO_ROOM_OFF_ROOM_ID, "11")
    env.variables[13] = nil
    env.timer(13).fire()
    env.next_event()
    assert_eq(env.events[#env.events], "Auto Room Off Countdown Cancelled")
    assert_eq(driver.variables.AUTO_ROOM_OFF_PENDING, "0")
    assert_eq(#env.device, 0, "no room or device command")
  end)
end

function tests.auto_room_off_sleep_snapshot_does_not_undo_selection()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off", "Asleep")
    env.setting("Asleep Room Off Delay", "0")
    display(1)
    assert_eq(#env.device, 0, "startup snapshot")
    driver.note_companion_session("DISCONNECTED")
    env.select(13, 0)
    env.select(11, 0)
    env.select(11, 201)
    driver.note_companion_session("SESSION_ACTIVE")
    driver.handle_companion_message({ _i = "FetchAttentionState", _c = { state = 1 }, _t = 3 })
    assert_eq(#env.device, 0, "reconnect while waking")
    display(4)
    display(1)
    assert_eq(#env.device, 1, "real sleep transition")
    env.setting("Asleep Room Off Delay", "60")
    assert_eq(env.timer(11).ms, 3600000)
  end)
end

local function app_playback(driver, app, state)
  driver.handle_airplay_mrp_update({client = app, app_bundle = app, player = "main", playback_state = state})
end

function tests.auto_room_off_discards_playback_on_airplay_reconnect()
  for _, screensaver_first in ipairs({false, true}) do
    with_auto_room_off(function(env, driver, display)
      driver.players.forget()
      env.setting("Auto Room Off", "Screensaver")
      driver.handle_airplay_mrp_update({event = "active_client", client = "music"})
      app_playback(driver, "music", 1)
      driver.players.app_opened("video")
      if screensaver_first then display(2) end
      assert_eq(env.timer(11), nil)
      driver.players.connection_reset()
      if not screensaver_first then display(2) end
      local idle = assert(env.timer(11), "an empty AirPlay session must allow countdown")
      app_playback(driver, "music", 1)
      assert_eq(env.timer(11), nil, "fresh music cancels the countdown")
      idle.fire()
      assert_eq(#env.device, 0)
      driver.players.connection_reset()
      assert(env.timer(11)).fire()
      assert_eq(env.device[1][2], "ROOM_OFF")
    end)
  end
end

function tests.auto_room_off_rechecks_unidentified_playback_after_reconnect()
  with_auto_room_off(function(env, driver, display)
    driver.players.forget()
    env.setting("Auto Room Off", "Screensaver")
    driver.handle_airplay_mrp_update({playback_state = 1})
    display(2)
    assert_eq(env.timer(11), nil)
    driver.players.connection_reset()
    assert(env.timer(11), "old unidentified playback must expire")
    driver.handle_airplay_mrp_update({playback_state = 1})
    assert_eq(env.timer(11), nil, "fresh play protects even when the proxy stays on PLAY")
    app_playback(driver, "music", 2)
    assert(env.timer(11), "identified players take precedence")
  end)
end

function tests.auto_room_off_uses_background_pause_after_a_launch()
  for _, pause_first in ipairs({true, false}) do
    with_auto_room_off(function(env, driver, display)
      driver.players.forget()
      env.setting("Auto Room Off", "Screensaver")
      driver.handle_airplay_mrp_update({event = "active_client", client = "music"})
      app_playback(driver, "music", 1)
      driver.players.app_opened("video")
      if pause_first then app_playback(driver, "music", 2) end
      display(2)
      if not pause_first then
        assert_eq(env.timer(11), nil, "still playing under the screensaver")
        app_playback(driver, "music", 2)
      end
      assert(env.timer(11), "a stale foreground play state cannot prevent Room Off")
      env.timer(11).fire()
      assert_eq(env.device[1][2], "ROOM_OFF")
    end)
  end
end

function tests.auto_room_off_protects_every_playing_app_until_the_last_one_stops()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off", "Screensaver")
    driver.handle_airplay_mrp_update({event = "active_client", client = "video"})
    app_playback(driver, "video", 2)
    app_playback(driver, "music", 1)
    display(2)
    assert_eq(env.timer(11), nil, "paused foreground, playing background")
    app_playback(driver, "second", 5)
    app_playback(driver, "music", 2)
    assert_eq(env.timer(11), nil, "another app is seeking")
    driver.handle_airplay_mrp_update({event = "remove_client", client = "second"})
    local paused = assert(env.timer(11), "removing the last playing client starts countdown")
    app_playback(driver, "music", 1)
    assert_eq(env.timer(11), nil, "background resume cancels countdown")
    paused.fire()
    assert_eq(#env.device, 0)
    driver.handle_airplay_mrp_update({event = "remove_player", client = "music", player = "main"})
    assert(env.timer(11), "removing the last playing player starts countdown")
  end)
end

function tests.auto_room_off_uses_the_selected_player_when_an_app_names_one()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off", "Screensaver")
    app_playback(driver, "music", 1)
    driver.handle_airplay_mrp_update({client = "music", player = "menu", playback_state = 2})
    display(2)
    assert_eq(env.timer(11), nil, "an unselected menu cannot hide playing music")
    driver.handle_airplay_mrp_update({event = "active_player", client = "music", player = "menu"})
    assert(env.timer(11), "ignore the old player once the app selects the paused menu")
    driver.handle_airplay_mrp_update({event = "active_player", client = "music", player = "main"})
    assert_eq(env.timer(11), nil, "the selected player is playing")
  end)
end

function tests.auto_room_off_waits_for_screensaver_playback_to_stop()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off", "Screensaver")
    driver.handle_airplay_mrp_update({playback_state = 1})
    display(2)
    assert_eq(env.timer(11), nil)
    driver.handle_airplay_mrp_update({playback_state = 2})
    local paused = env.timer(11)
    assert_eq(paused.ms, 900000)
    driver.handle_airplay_mrp_update({playback_state = 5})
    assert_eq(env.timer(11), nil, "seeking is active playback")
    paused.fire()
    assert_eq(#env.device, 0)
    driver.handle_airplay_mrp_update({playback_state = 3})
    assert_eq(env.timer(11).ms, 900000)
    env.timer(11).fire()
    assert_eq(env.device[1][2], "ROOM_OFF")
  end)
end

function tests.auto_room_off_default_sleep_delay_allows_wake_after_reselection()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off", "Asleep")
    display(3)
    env.select(11, 0)
    env.select(11, 201)
    display(1)
    local late = env.timer(11)
    assert_eq(late.ms, 60000)
    display(3)
    late.fire()
    assert_eq(#env.device, 0)
  end)
end

function tests.auto_room_off_serializes_simultaneous_room_events()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off Action", "Event Only")
    env.setting("Auto Room Off", "Screensaver")
    display(2)
    local count = #env.events
    env.timer(11).fire()
    env.timer(13).fire()
    assert_eq(#env.events, count + 1)
    assert_eq(env.events[count + 1], "Auto Room Off Triggered")
    assert_eq(driver.variables.AUTO_ROOM_OFF_ROOM_ID, "11")
    env.next_event()
    assert_eq(env.events[count + 2], "Auto Room Off Triggered")
    assert_eq(driver.variables.AUTO_ROOM_OFF_ROOM_ID, "13")
    assert_eq(driver.variables.AUTO_ROOM_OFF_PENDING, "0")
    assert_eq(#env.device, 0)
  end)
end

function tests.auto_room_off_rechecks_queued_event_only_room()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off Action", "Event Only")
    env.setting("Auto Room Off", "Screensaver")
    display(2)
    env.timer(11).fire()
    env.timer(13).fire()
    env.variables[13] = 999
    env.next_event()
    assert_eq(env.events[#env.events], "Auto Room Off Countdown Cancelled")
    assert_eq(driver.variables.AUTO_ROOM_OFF_PENDING, "0")
  end)
end

function tests.auto_room_off_cancellation_invalidates_queued_triggers()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off Action", "Event Only")
    env.setting("Auto Room Off", "Asleep")
    env.setting("Asleep Room Off Delay", "0")
    display(3)
    display(1)
    local first = driver.variables.AUTO_ROOM_OFF_ROOM_ID
    ExecuteCommand("Cancel Auto Room Off", {})
    assert_eq(driver.variables.AUTO_ROOM_OFF_ROOM_ID, first)
    env.next_event()
    assert_eq(env.events[#env.events], "Auto Room Off Countdown Cancelled")
    assert(driver.variables.AUTO_ROOM_OFF_ROOM_ID ~= first)
    local triggers = 0
    for _, event in ipairs(env.events) do
      if event == "Auto Room Off Triggered" then triggers = triggers + 1 end
    end
    assert_eq(triggers, 1)
    assert_eq(driver.variables.AUTO_ROOM_OFF_PENDING, "0")
  end)
end

function tests.auto_room_off_resumes_remaining_time_only_for_same_state_and_source()
  with_auto_room_off(function(env, driver, display)
    local now = 1000
    C4.GetTime = function() return now end
    env.setting("Auto Room Off", "Screensaver or Asleep")
    display(2)
    local stale = env.timer(11)
    now = now + 600000
    driver.note_companion_session("DISCONNECTED")
    now = now + 20000
    env.select(13, 0)
    env.select(13, 202)
    driver.note_companion_session("SESSION_ACTIVE")
    assert_eq(env.timer(11), nil)
    display(2)
    stale.fire()
    assert_eq(#env.device, 0)
    assert_eq(env.timer(11).ms, 300000)
    assert_eq(env.timer(13).ms, 900000)
    now = now + 90000
    driver.note_companion_session("DISCONNECTED")
    driver.note_companion_session("SESSION_ACTIVE")
    display(2)
    assert_eq(env.timer(11).ms, 210000)
    driver.note_companion_session("DISCONNECTED")
    driver.note_companion_session("SESSION_ACTIVE")
    display(1)
    assert_eq(env.timer(11).ms, 60000)
  end)
end

function tests.auto_room_off_ignores_shared_mini_app_and_removed_room()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off", "Screensaver")
    C4.GetBoundProviderDevice = function(_, id, input)
      if id == 202 and input == 3101 then return 501 end
    end
    env.select(21, 501)
    display(2)
    assert_eq(env.timer(21), nil, "shared Mini App could be running on another device")
    local stale = env.timer(11)
    Driver.C4MiniApps.room_sources[11] = nil
    driver.auto_room_off.refresh()
    stale.fire()
    assert_eq(#env.device, 0, "removed room")
  end)
end

function tests.auto_room_off_reports_timer_and_event_errors()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off", "Screensaver")
    env.setting("Auto Room Off Action", "Event Only")
    env.select(13, 0)
    local saved, errors = Driver.Log.error, {}
    Driver.Log.error = function(msg) errors[#errors + 1] = msg end
    local ok, err = pcall(function()
      local set = SetTimer
      SetTimer = function() return nil end
      display(2)
      SetTimer = set
      assert(errors[1]:find("Could not start Auto Room Off timer"))
      env.setting("Screensaver Room Off Delay", "180")
      assert_eq(env.timer(11).ms, 10800000)
      env.setting("Screensaver Room Off Delay", "1")
      assert_eq(env.timer(11).ms, 60000)
      C4.FireEvent = function() error("event delivery failed") end
      env.timer(11).fire()
      assert(errors[2]:find("Auto Room Off Triggered"))
      assert_eq(driver.variables.AUTO_ROOM_OFF_PENDING, "0")
    end)
    Driver.Log.error = saved
    if not ok then error(err, 0) end
  end)
end

function tests.auto_room_off_immediate_sleep_and_handoffs()
  with_auto_room_off(function(env, driver, display)
    env.setting("Auto Room Off", "Asleep")
    env.setting("Asleep Room Off Delay", "0")
    env.select(13, 0)
    display(2)
    assert_eq(env.timer(11), nil)
    display(1)
    display(1)
    assert_eq(#env.device, 1, "once on sleep")
    assert_eq(env.device[1][1], 11)
    env.select(13, 201)
    assert_eq(#env.device, 1, "allow wake on selection")
    display(3)
    env.setting("Auto Room Off", "Screensaver")
    env.setting("After Mini App Launch", "Select Native Apple TV Driver")
    env.setting("Native Apple TV Driver", "Theater [456]")
    C4.GetBoundProviderDevice = function(_, id, input)
      if id == 202 and input == 3101 then return 345 end
    end
    local consumers = C4.GetBoundConsumerDevices
    C4.GetBoundConsumerDevices = function(self, id, binding)
      if id == 456 then return { [457] = "Native" } end
      return consumers(self, id, binding)
    end
    env.select(11, 345)
    display(2)
    assert_eq(env.timer(11), nil)
    env.select(11, 457)
    env.timer(11).fire()
    assert_eq(#env.device, 2, "selected native proxy")
    driver.cancel_driver_timers()
    assert_eq(env.timer(13), nil, "cleanup on destroy")
  end)
end

function tests.direct_watch_returns_control_without_launching_an_app()
  with_msp_c4(function(env)
    local driver, saved_timer = Driver.C4Driver, SetTimer
    function env.select(room, source)
      env.variables[room], Driver.C4MiniApps.room_sources[room] = source, source
      driver.MSP.room_source_changed(room, source)
    end
    local send, launch = driver.send_remote_button, driver.launch_app
    local wake, launches = 0, 0
    driver.send_remote_button = function(key) assert_eq(key, "WAKE") wake = wake + 1 end
    driver.launch_app = function() launches = launches + 1 end
    local ok, err = pcall(function()
      local timers = {}
      SetTimer = function(name, _, fn) timers[name] = fn end
      env.select(11, 203)
      assert_eq(timers.AppleTV_direct_11, nil)
      Properties["Watch Menu Options"] = "Both"
      env.select(11, 202)
      assert_eq(timers.AppleTV_direct_11, nil, "switcher never triggers a handoff")
      env.select(11, 203)
      env.variables[11] = 999
      timers.AppleTV_direct_11()
      assert_eq(#env.device, 0, "live source changed before feedback")
      assert_eq(wake, 0)
      env.select(11, 203)
      timers.AppleTV_direct_11()
      assert_eq(#env.device, 1)
      assert_eq(env.device[1][1], 11)
      assert_eq(env.device[1][2], "SELECT_VIDEO_DEVICE")
      assert_eq(env.device[1][3].deviceid, 201)
      assert_eq(wake, 1)
      assert_eq(launches, 0)
      env.select(11, 201)
      timers.AppleTV_verify_handoff_11()
      assert_eq(#env.device, 1)
    end)
    SetTimer = saved_timer
    driver.send_remote_button, driver.launch_app = send, launch
    if not ok then error(err, 0) end
  end)
end

function tests.opening_the_app_list_does_not_leave_the_room_listening()
  with_msp_c4(function(env)
    local MiniApps, saved_listener = Driver.C4MiniApps, RegisterVariableListener
    local listeners, video = {}, 201
    C4.GetDevicesByC4iName = function() return { [11] = "Den" } end
    C4.GetDeviceVariable = function(_, _, var) return var == 1002 and video or 201 end
    RegisterVariableListener = function(room, var, fn) listeners[room .. ":" .. var] = fn end
    local ok, err = pcall(function()
      MiniApps.register_rooms()
      local audio_changed = assert(listeners["11:1001"])
      audio_changed(11, 1001, "201")
      assert_eq(#env.device, 0, "no direct entry to collide with")
      Properties["Watch Menu Options"] = "Both"
      audio_changed(11, 1001, "0")
      audio_changed(11, 1001, "999")
      assert_eq(#env.device, 0, "other audio is left alone")
      video = 0
      audio_changed(11, 1001, "201")
      assert_eq(#env.device, 0, "browsing never turns on video")
      video = 201
      audio_changed(11, 1001, "201")
      assert_eq(#env.device, 1)
      assert_eq(env.device[1][1], 11)
      assert_eq(env.device[1][2], "SELECT_VIDEO_DEVICE")
      assert_eq(env.device[1][3].deviceid, 201)
    end)
    RegisterVariableListener = saved_listener
    if not ok then error(err, 0) end
  end)
end

local function watch_rooms(env, routes)
  C4.RoomGetId = function() return 99 end
  C4.GetDevicesByC4iName = function() return { [11] = "TV", [12] = "Bedroom", [99] = "Rack" } end
  C4.RoomGetVideoDevices = function(_, room) return routes[room] end
  Driver.Storage.save = function(state)
    env.saves = (env.saves or 0) + 1
    env.saved = state.watch_rooms
  end
end

function tests.direct_watch_uses_video_routes_and_preserves_installer_changes()
  with_msp_c4(function(env)
    local configure = Driver.C4Driver.MSP.configure_watch
    watch_rooms(env, { [11] = { ["201"]="HDMI", ["203"]="HDMI" }, [12] = { [201]="HDMI", [203]="HDMI" } })
    for _, mode in ipairs({"Both", "Direct Selection Only", "Apps Only"}) do
      env.device = {}
      configure(mode)
      assert_eq(#env.device, 4)
      local seen = {}
      for _, action in ipairs(env.device) do
        local room, params = action[1], action[3]
        assert_eq(action[2], "SET_DEVICE_HIDDEN_STATE")
        assert_eq(params.PROXY_GROUP, "OrderedWatchList")
        seen[room .. "/" .. params.DEVICE_ID] = params.IS_HIDDEN
      end
      for _, room in ipairs({11,12}) do
        assert_eq(seen[room .. "/201"], mode == "Direct Selection Only")
        assert_eq(seen[room .. "/203"], mode == "Apps Only")
      end
      Driver.state = { watch_rooms = env.saved }
      Driver.C4Driver.MSP.forget_lookups()
      configure(mode, true)
      configure(mode)
      assert_eq(#env.device, 4, "no visibility writes on reload or unchanged property")
    end
    assert_eq(env.saves, 3)
  end)
end

function tests.direct_watch_applies_defaults_only_when_both_routes_appear()
  with_msp_c4(function(env)
    local routes = { [11] = { [201]="HDMI" }, [12] = { [203]="HDMI" } }
    watch_rooms(env, routes)
    local configure = Driver.C4Driver.MSP.configure_watch
    configure("Apps Only", true)
    assert_eq(#env.device, 0)
    routes[11][203] = "HDMI"
    configure("Apps Only", true)
    assert_eq(#env.device, 1, "leave original picker visibility alone")
    assert_eq(env.device[1][1], 11)
    assert_eq(env.device[1][3].DEVICE_ID, 203)
    assert_eq(env.device[1][3].IS_HIDDEN, true)
    routes[12][201] = "HDMI"
    configure("Apps Only", true)
    assert_eq(#env.device, 2)
    assert_eq(env.device[2][1], 12)
    assert_eq(env.device[2][3].DEVICE_ID, 203)
  end)
end

function tests.direct_watch_routes_transport_without_a_mini_app()
  with_msp_c4(function(env, sent)
    local calls = {}
    Driver.C4MiniApps.handle_proxy_command = function(binding, command)
      calls[#calls + 1] = {binding, command}
    end
    ReceivedFromProxy(5002, "SET_INPUT", { INPUT = "1003", OUTPUT = "2000" })
    assert_eq(#sent("INPUT_OUTPUT_CHANGED", 5002), 1)
    assert_eq(#calls, 0, "direct input bypasses the mini app launch path")
    ReceivedFromProxy(5003, "PLAY", {})
    assert_eq(calls[1][1], 5003)
    assert_eq(calls[1][2], "PLAY")
    ReceivedFromProxy(5002, "SET_INPUT", { INPUT = "3101", OUTPUT = "2000" })
    assert_eq(calls[2][1], 5002)
    assert_eq(calls[2][2], "SET_INPUT", "existing mini app path")
  end)
end

function tests.direct_watch_missing_proxy_keeps_the_picker_available()
  with_msp_c4(function(env)
    local msp = Driver.C4Driver.MSP
    watch_rooms(env, { [11] = { [201]="HDMI" } })
    local consumers = C4.GetBoundConsumerDevices
    C4.GetBoundConsumerDevices = function(self, id, binding)
      if binding == 5003 then return {} end
      return consumers(self, id, binding)
    end
    msp.configure_watch("Direct Selection Only")
    assert_eq(#env.device, 1)
    assert_eq(env.device[1][3].DEVICE_ID, 201)
    assert_eq(env.device[1][3].IS_HIDDEN, false)
  end)
end

function tests.direct_watch_keeps_the_switcher_out_of_the_watch_menu()
  with_msp_c4(function(env)
    watch_rooms(env, { [11] = { [201]="HDMI", [203]="HDMI" } })
    Properties["Watch Menu Options"] = "Both"
    Driver.C4MiniApps.hide_proxy_in_all_rooms(5002)
    Driver.C4Driver.MSP.configure_watch("Both")
    local shown = {}
    for _, action in ipairs(env.device) do
      local params = action[3]
      shown[action[1] .. "/" .. params.DEVICE_ID] = not params.IS_HIDDEN
    end
    assert_eq(shown["11/201"], true)
    assert_eq(shown["11/202"], false)
    assert_eq(shown["11/203"], true)
    assert_eq(shown["12/203"], nil)
    assert_eq(shown["12/202"], false)
    assert_eq(Driver.C4Driver.MSP.is_own_device(203), true)
  end)
end

function tests.msp_now_playing_sends_queue_room_bars_and_dashboard()
  with_msp_c4(function(env, sent, events)
    Driver.C4Driver.handle_airplay_mrp_update({ title = "Pilot", series = "A Show", item_id = "item-7",
      artwork_url = "https://example.com/a.jpg", playback_state = 1 })

    local bars = sent("UPDATE_MEDIA_INFO", 5001)
    local last = {}
    for _, bar in ipairs(bars) do last[bar.params.ROOMID or "none"] = bar.params end
    assert_eq(last.none.LINE1, "Pilot", "room bar title")
    assert_eq(last.none.LINE2, "A Show", "room bar subtitle")
    assert_eq(last.none.IMAGEURL, "b64:https://example.com/a.jpg", "room bar art is base64")
    assert_eq(last.none.MERGE, "False", "room bar replaces")
    assert_eq(last["11"].LINE1, "Pilot", "room on the media service proxy")
    assert_eq(last["13"].LINE1, "Pilot", "room on the switch")
    assert_eq(last["12"], nil, "room on another device")

    local queue = events("QueueChanged")
    local args = queue[#queue].EVTARGS
    assert(args:find("<NowPlayingIndex>1</NowPlayingIndex>", 1, true), "now playing index")
    assert(args:find("<mediatype>music</mediatype>", 1, true), "media type")
    assert(args:find("<Title>Pilot</Title><SubTitle>A Show</SubTitle>", 1, true), "queue title")
    assert(args:find("<ImageUrl>https://example.com/a.jpg</ImageUrl>", 1, true), "queue art")
    local dash = events("DashboardChanged")
    assert_eq(dash[#dash].EVTARGS, "<Items>SkipRev Pause SkipFwd</Items>", "playing shows pause")
    assert_eq(#sent("PLAY"), 0, "no media_player play state")
    assert_eq(table.concat(env.events, ","), "Now Playing Changed,Playback Started", "events still fire")

    Driver.C4Driver.handle_airplay_mrp_update({ playback_state = 2 })
    dash = events("DashboardChanged")
    assert_eq(dash[#dash].EVTARGS, "<Items>SkipRev Play SkipFwd</Items>", "paused shows play")

    local before = #env.proxy
    Driver.C4Driver.handle_airplay_mrp_update({ playback_state = 2 })
    assert_eq(#env.proxy, before, "nothing new to send")

    Driver.C4Driver.handle_airplay_mrp_update({ playback_state = 3 })
    bars = sent("UPDATE_MEDIA_INFO", 5001)
    local stopped = bars[#bars].params
    assert_eq(stopped.LINE1, "Apple TV", "stopped shows the device")
    assert_eq(stopped.LINE2, "", "stopped subtitle")
    assert_eq(stopped.IMAGEURL, "b64:controller://driver/appleTV/icons/device/experience_512.png",
      "device icon fallback follows the file name")

    Driver.C4Driver.set_attention_state(1)
    bars = sent("UPDATE_MEDIA_INFO", 5001)
    assert_eq(bars[#bars].params.LINE1, "Apple TV is asleep", "asleep")
  end)
end

function tests.msp_reload_resumes_monitoring_only_for_selected_rooms()
  with_msp_c4(function()
    local driver = Driver.C4Driver
    local original, timer = driver.MSP.room_selected, SetTimer
    local starts = 0
    driver.MSP.room_selected = function() starts = starts + 1 end
    SetTimer = nil
    local ok, err = pcall(function()
      driver.late_init()
      assert_eq(starts, 1, "resume once when already selected")
      Driver.C4MiniApps.room_sources = { [11] = 0, [12] = 999 }
      driver.late_init()
      assert_eq(starts, 1, "leave idle rooms alone")
    end)
    driver.MSP.room_selected, SetTimer = original, timer
    if not ok then error(err, 0) end
  end)
end

function tests.airplay_batched_snapshot_reaches_now_playing()
  with_msp_c4(function(_, sent)
    local PB, plist = Driver.PB, Driver.BPlist
    local function frame(kind, field, body)
      local msg = PB.field_varint(1, kind) .. (field and PB.field_message(field, body) or "")
      return PB.varint(#msg) .. msg
    end
    local app = PB.field_string(2, "com.example.tv") .. PB.field_string(7, "Example")
    local path = PB.field_message(2, app) .. PB.field_message(3, PB.field_string(1, "main"))
    local function state(title)
      local info = PB.field_string(9, title)
      return frame(4, 9, PB.field_message(1, info) .. PB.field_varint(6, 1) .. PB.field_message(9, path))
    end
    local replies = 0
    local channel = setmetatable({ send_reply = function(_, seq)
      assert_eq(seq, 42)
      replies = replies + 1
    end }, { __index = Driver.AirPlayDataChannelClient })
    local function receive(bytes)
      channel:handle_payload("sync", 42, plist.encode({params = {data = plist.bytes(bytes)}}))
    end
    receive(frame(65) .. frame(17) .. frame(46, 50, PB.field_message(1, app)) ..
      frame(47, 51, PB.field_message(1, path)) .. state("Pilot") .. frame(104) ..
      state(string.rep("Episode ", 20)))
    assert_eq(replies, 1, "one reply per frame")
    local bars = sent("UPDATE_MEDIA_INFO", 5001)
    assert(#bars > 0, "batched player state should update the room media bar")
    assert_eq(bars[#bars].params.LINE1, string.rep("Episode ", 20), "last state, multibyte length")
    assert_eq(Driver.C4Driver.variables.PLAY_STATE, "Playing")
    assert_eq(Driver.C4Driver.variables.CURRENT_APP, "Example")
    receive(state("Finale") .. PB.varint(20) .. "short")
    receive(string.char(128))
    assert_eq(Driver.C4Driver.variables.TITLE, "Finale", "keep complete updates before a truncated tail")
    assert_eq(replies, 3)
  end)
end

function tests.msp_unfilled_bundle_id_is_not_shown()
  local PB = Driver.PB
  local function state_message(name, playback)
    local client = PB.field_string(2, "$(PRODUCT_BUNDLE_IDENTIFIER)") .. (name and PB.field_string(7, name) or "")
    local state = PB.field_varint(6, playback or 2) .. PB.field_message(9, PB.field_message(2, client))
    return PB.field_varint(1, 4) .. PB.field_message(9, state)
  end
  with_msp_c4(function(_, sent, events)
    local function receive(message)
      Driver.C4Driver.handle_airplay_mrp_update(PB.extract_protocol_update(message))
    end
    Driver.C4Driver.handle_airplay_mrp_update({ title = "Pilot", playback_state = 1 })

    receive(state_message())
    local bars = sent("UPDATE_MEDIA_INFO", 5001)
    assert_eq(bars[#bars].params.LINE1, "Apple TV", "unnamed app shows as Apple TV")
    assert_eq(bars[#bars].params.LINE2, "", "no subtitle")
    local queue = events("QueueChanged")
    assert(queue[#queue].EVTARGS:find("<Title>Apple TV</Title><SubTitle></SubTitle>", 1, true), "queue title")
    assert_eq(Properties["Current App"], "", "current app is blank")
    assert_eq(Properties["Now Playing"], "", "the last app's title is cleared")
    assert_eq(Properties["Play State"], "Paused", "play state still updates")

    receive(state_message("Some App"))
    bars = sent("UPDATE_MEDIA_INFO", 5001)
    assert_eq(bars[#bars].params.LINE1, "Apple TV", "paused snapshot stays neutral")
    receive(state_message("Some App", 1))
    bars = sent("UPDATE_MEDIA_INFO", 5001)
    assert_eq(bars[#bars].params.LINE1, "Some App", "the app's own name is used")
    assert_eq(Properties["Current App"], "Some App", "current app name")
  end)
end

function tests.msp_get_queue_answers_the_asking_navigator()
  with_msp_c4(function(env, sent, events)
    Driver.Companion.now_playing = { title = "Song", artist = "Band", artwork_url = "https://x/y.jpg" }
    ReceivedFromProxy(5001, "GetQueue", { NAVID = "nav1", ROOMID = "11", SEQ = "5" })
    local reply = sent("DATA_RECEIVED")[1].params
    assert_eq(reply.NAVID, "nav1", "reply navigator")
    assert_eq(reply.SEQ, "5", "reply sequence")
    local queue = events("QueueChanged")
    assert_eq(queue[#queue].NAVID, "nav1", "queue to the asking navigator")
    assert_eq(queue[#queue].ROOMS, "11", "queue for its room")
    assert(queue[#queue].EVTARGS:find("<ImageUrl>https://x/y.jpg</ImageUrl>", 1, true), "art")

    env.proxy = {}
    ReceivedFromProxy(5001, "GetDashboard", { NAVID = "nav1", SEQ = "6" })
    assert_eq(#events("DashboardChanged"), 1, "dashboard on request")
    ReceivedFromProxy(5001, "GetSettings", { NAVID = "nav1", SEQ = "7" })
    assert_eq(#sent("DATA_RECEIVED"), 2, "quiet requests are answered")

    env.proxy = {}
    Driver.C4MiniApps.room_sources[12] = 201
    Driver.C4Driver.MSP.room_source_changed(12, "201")
    assert_eq(sent("UPDATE_MEDIA_INFO")[1].params.ROOMID, "12", "a room that switches over gets the bar")
    Driver.C4Driver.MSP.room_source_changed(14, "999")
    assert_eq(#sent("UPDATE_MEDIA_INFO"), 1, "a room on another device does not")
  end)
end

function tests.msp_browse_lists_apps_with_icons_and_open_switches_the_room()
  with_msp_c4(function(env, sent)
    Driver.Companion.app_list_rows = {
      { name = "Netflix", identifier = "com.netflix.Netflix" },
      { name = "YouTube", identifier = "com.google.ios.youtube" },
    }
    Driver.state.app_icons["com.netflix.Netflix"] = "https://icons/netflix.jpg"
    ReceivedFromProxy(5001, "Browse", { NAVID = "nav1", SEQ = "1", SCREENID = "AppsScreen" })
    local list = sent("DATA_RECEIVED")[1].params.DATA
    assert(list:find("<id>com.netflix.Netflix</id><title>Netflix</title><default_action>OpenApp</default_action>" ..
      '<image_list width="300" height="300">https://icons/netflix.jpg</image_list>', 1, true), "netflix item")
    assert(list:find("<title>YouTube</title>", 1, true), "youtube item")
    assert(list:find("controller://driver/appleTV/icons/device/experience_512.png", 1, true),
      "fallback icon until looked up")

    local saved_state
    Driver.Storage.save = function(state) saved_state = state end
    assert_eq(#env.urls, 1, "one lookup at a time, only for the missing icon")
    assert_eq(env.urls[1].url, "https://itunes.apple.com/lookup?bundleId=com.google.ios.youtube", "lookup url")
    env.urls[1].callback(1, '{"results":[{"artworkUrl512":"https:\\/\\/is1.mzstatic.com\\/a\\/512x512bb.jpg"}]}', 200)
    assert_eq(Driver.state.app_icons["com.google.ios.youtube"], "https://is1.mzstatic.com/a/300x300bb.jpg",
      "icon stored at list size")
    assert_eq(saved_state.app_icons["com.google.ios.youtube"], "https://is1.mzstatic.com/a/300x300bb.jpg",
      "icons persist")

    Driver.Companion.app_list_rows[3] = { name = "TV", identifier = "com.apple.TVWatchList" }
    Driver.C4Driver.MSP.fetch_icons(Driver.Companion.app_list_rows)
    env.urls[2].callback(2, '{"resultCount":0,"results":[]}', 200)
    assert(env.urls[3].url:find("&entity=tvSoftware", 1, true), "tvOS lookup second")
    env.urls[3].callback(3, '{"resultCount":0,"results":[]}', 200)
    assert_eq(Driver.state.app_icons["com.apple.TVWatchList"], nil, "not listed keeps the fallback")
    Driver.C4Driver.MSP.fetch_icons(Driver.Companion.app_list_rows)
    assert_eq(#env.urls, 3, "a missing icon is not looked up again")

    local launched = {}
    Driver.C4Driver.launch_app = function(id) launched[#launched + 1] = id end
    ReceivedFromProxy(5001, "OpenApp", { NAVID = "nav1", SEQ = "2", ROOMID = "12",
      ARGS = '<args><arg name="id">com.netflix.Netflix</arg></args>' })
    assert_eq(launched[1], "com.netflix.Netflix", "opens the app")
    assert_eq(env.device[1][1], 12, "room on another device")
    assert_eq(env.device[1][2], "SELECT_VIDEO_DEVICE", "switches to the Apple TV")
    assert_eq(env.device[1][3].deviceid, 201, "the media service proxy")

    env.variables[11] = 201
    ReceivedFromProxy(5001, "OpenApp", { ROOMID = "11", ARGS = '<args><arg name="id">com.netflix.Netflix</arg></args>' })
    assert_eq(#env.device, 1, "a room already watching is left alone")
    assert_eq(#launched, 2, "and the app still opens")
  end)
end

function tests.msp_voice_build_answers_voice_and_now_playing()
  with_msp_c4(function(_, sent, events)
    C4.GetCapability = function(_, name)
      return (name == "apple_tv_media_service" or name == "push-to-talk") and "True" or nil
    end
    local saved_persist = PersistData
    PersistData = {}
    local url = "c4vc://1@192.0.2.10:9251/"
    local ok, err = pcall(function()
      ExecuteCommand("ACTIVE", { URL = url, ID = "1" })
      assert_eq(sent("SET_PTT_URL", 5001)[1].params.URL, url, "proxy learns the PTT URL")
      assert_eq(UIRequest("GET_VOICE_TARGET_CONFIG", {}), "<TargetConfig>" .. url .. "</TargetConfig>", "voice target")
      assert_eq(UIRequest("GET_VOICE_TARGET_TYPE", {}), "<TargetType>appletv</TargetType>", "voice target type")
      Driver.C4Driver.publish_now_playing()
      assert(#events("QueueChanged") > 0, "now playing is still published")
    end)
    ExecuteCommand("NOT_ACTIVE", {})
    PersistData = saved_persist
    if not ok then error(err, 0) end
  end)
end

function tests.msp_links_the_apple_tv_to_its_switch_once()
  with_msp_c4(function()
    local bound, binds = {}, {}
    C4.GetBoundProviderDevice = function(_, device, binding) return bound[device .. ":" .. binding] or 0 end
    C4.Bind = function(_, provider, output, consumer, input, class)
      binds[#binds + 1] = table.concat({ provider, output, consumer, input, class }, " ")
      bound[consumer .. ":" .. input] = provider
    end
    Driver.C4Driver.MSP.link_switch()
    assert_eq(table.concat(binds, ", "), "201 2002 202 1002 HDMI, 201 4002 202 3002 HDMI, 203 2003 202 1003 HDMI, 203 4003 202 3003 HDMI", "both sources linked")
    Driver.C4Driver.MSP.link_switch()
    assert_eq(#binds, 4, "links that exist are left alone")
    bound = {}
    C4.GetCapability = function() return nil end
    Driver.C4Driver.MSP.forget_lookups()
    Driver.C4Driver.MSP.link_switch()
    assert_eq(#binds, 4, "the media_player build never binds")
  end)
end

function tests.msp_browse_with_no_apps_refreshes_the_list()
  with_msp_c4(function(_, sent)
    local refreshed = 0
    local saved = Driver.C4Driver.refresh_app_list
    Driver.C4Driver.refresh_app_list = function() refreshed = refreshed + 1 end
    Driver.Companion.app_list_rows = {}
    ReceivedFromProxy(5001, "Browse", { NAVID = "nav1", SEQ = "1" })
    Driver.C4Driver.refresh_app_list = saved
    assert_eq(refreshed, 1, "asks the Apple TV for its apps")
    assert(sent("DATA_RECEIVED")[1].params.DATA:find("<title>No apps yet</title>", 1, true), "placeholder")
  end)
end

function tests.msp_remote_keys_and_transport_reach_the_apple_tv()
  with_msp_c4(function(_, sent)
    local pressed = {}
    Driver.C4Driver.remote_button_action = function(hid, action) pressed[#pressed + 1] = hid .. ":" .. tostring(action) end
    ReceivedFromProxy(5001, "UP", {})
    ReceivedFromProxy(5001, "START_DOWN", {})
    ReceivedFromProxy(5001, "STOP_DOWN", {})
    ReceivedFromProxy(5001, "PLAY_PAUSE", { NAVID = "nav1", SEQ = "9" })
    ReceivedFromProxy(5001, "SKIP_FWD", {})
    ReceivedFromProxy(5002, "PASSTHROUGH", { PASSTHROUGH_COMMAND = "LEFT" })
    assert_eq(table.concat(pressed, ","), "UP:nil,DOWN:down,DOWN:up,PLAY_PAUSE:nil,RIGHT:nil,LEFT:nil", "keys")
    assert_eq(sent("DATA_RECEIVED")[1].params.SEQ, "9", "a navigator's key is answered")
  end)
end

function tests.msp_switch_selects_the_apple_tv_and_keeps_mini_apps()
  with_msp_c4(function(env, sent)
    local forwarded = {}
    Driver.C4MiniApps.handle_proxy_command = function(binding, command, params)
      forwarded[#forwarded + 1] = binding .. ":" .. command .. ":" .. tostring(params.INPUT)
    end
    ReceivedFromProxy(5002, "SET_INPUT", { INPUT = "1002", OUTPUT = "2000" })
    local changed = sent("INPUT_OUTPUT_CHANGED", 5002)
    assert_eq(changed[1].params.INPUT, "1002", "switch reports its input")
    assert_eq(changed[1].params.OUTPUT, "2000", "and output")
    assert_eq(env.connected, true, "selecting the Apple TV connects to it")
    assert_eq(#forwarded, 0, "its own input is not a Mini App")
    assert(#sent("UPDATE_MEDIA_INFO") > 0, "now playing published on select")

    ReceivedFromProxy(5002, "SET_INPUT", { INPUT = "3103", OUTPUT = "2000" })
    assert_eq(forwarded[1], "5002:SET_INPUT:3103", "Mini App inputs launch as before")
    assert_eq(#sent("INPUT_OUTPUT_CHANGED", 5002), 2, "and report the switch")
  end)
end

function tests.standard_builds_ignore_navigator_requests()
  with_msp_c4(function(env, sent)
    C4.GetCapability = function() return nil end
    Driver.C4Driver.MSP.forget_lookups()
    Driver.C4Driver.handle_airplay_mrp_update({ title = "Pilot", playback_state = 1 })
    ReceivedFromProxy(5001, "GetQueue", { NAVID = "nav1", SEQ = "5" })
    assert_eq(#sent("SEND_EVENT"), 0, "no queue or dashboard")
    assert_eq(#sent("DATA_RECEIVED"), 0, "no navigator replies")
    assert_eq(sent("UPDATE_MEDIA_INFO")[1].params.IMAGEURL,
      "controller://driver/appleTV/icons/device/experience_512.png", "media_player info is not base64")
    assert_eq(sent("UPDATE_MEDIA_INFO")[1].params.ROOMID, nil, "no per-room copies")
    assert_eq(#sent("PLAY"), 1, "media_player play state")
  end)
end

local function with_repair(body)
  local C4Driver, Companion, Crypto = Driver.C4Driver, Driver.Companion, Driver.Crypto
  local connect, airplay = C4Driver.connect_companion, C4Driver.try_companion_credentials_for_airplay
  local provider, credentials, target = Crypto.provider, Companion.credentials, C4Driver.pairing_target
  local old_set_timer, cached_port, has_cached = SetTimer, Driver.MDNS.cached_port, Driver.MDNS.has_cached_port
  local srp = {}
  for name, fake in pairs({ compute_A = string.rep("A", 384), compute_x = "x", compute_u = "u",
    compute_session_key = string.rep("K", 64), compute_M1 = string.rep("M", 64), verify_M2 = true }) do
    srp[name] = Driver.SRP[name]
    Driver.SRP[name] = function() return fake end
  end
  local ok, err = pcall(with_msp_c4, function(env, sent)
    env.sockets, env.timers, env.pressed, env.now, env.identity_ok = {}, {}, {}, 1000000, true
    C4Driver.connect_companion = connect
    C4Driver.try_companion_credentials_for_airplay = function() env.airplay_shared = true end
    C4Driver.remote_button_action = function(hid) env.pressed[#env.pressed + 1] = hid end
    Driver.Storage.save = function(state) env.saved = state.companion_credentials end
    Driver.MDNS.cached_port = function() return 49153 end
    Driver.MDNS.has_cached_port = function() return true end
    SetTimer = function(name, _, callback) env.timers[name] = callback end
    C4.GetTime = function() return env.now end
    C4.CreateTCPClient = function()
      local socket = { writes = {} }
      for _, name in ipairs({ "OnConnect", "OnRead", "OnDisconnect", "OnError" }) do
        socket[name] = function(self, callback) self["_" .. name] = callback; return self end
      end
      function socket:Connect() return self end
      function socket:ReadUpTo() end
      function socket:Write(data) self.writes[#self.writes + 1] = data end
      function socket:Close() self.closed = true end
      env.sockets[#env.sockets + 1] = socket
      return socket
    end
    Crypto.provider = {
      generate_x25519_keypair = function() return { private_key = "p", public_key = string.rep("P", 32) } end,
      generate_ed25519_keypair = function() return { private_key = string.rep("s", 32), public_key = string.rep("p", 32) } end,
      pair_verify_response = function()
        assert(env.identity_ok, Crypto.IDENTITY_MISMATCH)
        return "response", "shared"
      end,
      hkdf_sha512 = function() return string.rep("k", 32) end,
      ed25519_sign = function() return string.rep("S", 64) end,
      random_bytes = function(n) return string.rep("r", n) end,
      encrypt = function(_, data) return data .. string.rep("\0", 16) end,
      decrypt = function(_, data) return data:sub(1, -17) end,
    }
    function env.reply(frame_type, tlv)
      local socket = env.sockets[#env.sockets]
      socket._OnRead(socket, Driver.CompanionFrame.encode(Driver.CompanionFrame[frame_type],
        Driver.OPACK.encode(Driver.OPACK.dict({ { "_pd", Driver.OPACK.bytes(Driver.TLV8.encode_ordered(tlv)) } }))))
    end
    function env.accept_socket()
      local socket = env.sockets[#env.sockets]
      socket._OnConnect(socket)
      return socket
    end
    function env.verify(code)
      env.accept_socket()
      env.reply("PV_NEXT", { { 3, string.rep("P", 32) }, { 5, "challenge" } })
      if code then env.reply("PV_NEXT", { { 6, "\4" }, { 7, string.char(code) } }) end
    end
    function env.show_code()
      env.accept_socket()
      env.reply("PS_NEXT", { { 6, "\2" }, { 2, string.rep("s", 16) }, { 3, string.rep("B", 384) } })
    end
    function env.finish_pairing()
      env.reply("PS_NEXT", { { 6, "\4" }, { 4, string.rep("2", 64) } })
      env.reply("PS_NEXT", { { 6, "\6" }, { 5, Driver.TLV8.encode_ordered({
        { 1, "NEW-ATV" }, { 3, string.rep("n", 32) }, { 10, string.rep("S", 64) } }) .. string.rep("\0", 16) } })
    end
    function env.list()
      env.proxy = {}
      ReceivedFromProxy(5001, "Browse", { NAVID = "halo", SEQ = "1" })
      return sent("DATA_RECEIVED")[1].params.DATA
    end
    function env.pick(id)
      env.proxy = {}
      ReceivedFromProxy(5001, "OpenApp", { NAVID = "halo", SEQ = "2", ROOMID = "12",
        ARGS = '<args><arg name="id">' .. id .. "</arg></args>" })
      return sent("DATA_RECEIVED")[1].params.DATA
    end
    Properties = { ["Apple TV Address"] = "192.0.2.5" }
    C4Driver.import_credentials("aa:bb:cc:dd")
    env.saved = nil
    C4Driver.connect_companion()
    body(env, C4Driver, Companion)
  end)
  C4Driver.clear_repair()
  C4Driver.connect_companion, C4Driver.try_companion_credentials_for_airplay = connect, airplay
  Crypto.provider, Companion.credentials, C4Driver.pairing_target = provider, credentials, target
  SetTimer, Driver.MDNS.cached_port, Driver.MDNS.has_cached_port = old_set_timer, cached_port, has_cached
  for name, original in pairs(srp) do Driver.SRP[name] = original end
  if not ok then error(err, 0) end
end

function tests.repair_from_the_on_screen_list_replaces_a_refused_pairing()
  with_repair(function(env, C4Driver, Companion)
    env.verify(2)
    assert_eq(C4Driver.repair.lost, true, "a refused pairing is noticed")
    assert_eq(Companion.client.session, nil, "and never becomes a session")
    assert(Properties["Connection State"]:find("Pairing Lost", 1, true), "Composer says so")
    assert_eq(C4Driver.MSP.now_playing().title, "Apple TV needs pairing", "so does the remote's screen")
    assert(env.list():find("<id>repair:start</id>", 1, true), "the app list offers to pair")
    assert_eq(#env.sockets, 1, "looking at the list shows no code")

    ReceivedFromProxy(5001, "START_UP", {})
    ReceivedFromProxy(5001, "STOP_UP", {})
    assert_eq(#env.sockets, 2, "a press starts pairing once")
    assert_eq(#env.pressed, 0, "and is not sent as a button")
    env.show_code()
    assert(env.list():find("<id>repair:0</id><title>0</title>", 1, true), "the list has digits")
    assert_eq(env.pick("repair:9"), "<NextScreen>AppsScreen</NextScreen>", "a digit redraws the list")
    assert_eq(env.pick("repair:clear"), "<NextScreen>AppsScreen</NextScreen>", "starting over")
    env.pick("repair:4")
    env.pick("repair:0")
    assert(env.list():find("Code: 40__", 1, true), "progress is shown")
    env.pick("repair:7")
    assert_eq(#env.device, 0, "digits don't switch rooms")
    local submitted
    local submit = Companion.client.pair_setup_submit_pin
    Companion.client.pair_setup_submit_pin = function(self, pin) submitted = pin; return submit(self, pin) end
    assert_eq(env.pick("repair:1"), "<NextScreen>#nowplaying</NextScreen>", "the last digit leaves the list")
    assert_eq(submitted, "4071", "the code")
    env.finish_pairing()

    assert_eq(C4Driver.repair.lost, false, "paired")
    assert(env.saved:find(Driver.Bytes.hex("NEW-ATV"), 1, true), "new credentials are saved")
    assert_eq(env.airplay_shared, true, "AirPlay is paired again too")
    assert_eq(#env.sockets, 3, "and it reconnects")
    ReceivedFromProxy(5001, "UP", {})
    assert_eq(env.pressed[1], "UP", "buttons work again")
  end)
end

function tests.repair_takes_the_code_from_number_buttons()
  with_repair(function(env, C4Driver, Companion)
    env.identity_ok = false
    env.verify()
    assert_eq(C4Driver.repair.lost, true, "a reset Apple TV has a new identity")
    ReceivedFromProxy(5001, "NUMBER_5", {})
    env.show_code()
    for _, digit in ipairs({ 1, 2, 3, 4 }) do
      ReceivedFromProxy(5001, "START_NUMBER_" .. digit, {})
      ReceivedFromProxy(5001, "STOP_NUMBER_" .. digit, {})
    end
    assert_eq(C4Driver.repair.digits, "1234", "the press that asked for the code is not part of it")
    assert_eq(Companion.client.state, "PAIR_SETUP_M3_SENT", "submitted")
  end)
end

function tests.repair_wrong_code_or_timeout_keeps_the_saved_pairing()
  with_repair(function(env, C4Driver, Companion)
    env.verify(2)
    ReceivedFromProxy(5001, "SELECT", {})
    env.show_code()
    for _ = 1, 4 do ReceivedFromProxy(5001, "NUMBER_1", {}) end
    env.reply("PS_NEXT", { { 6, "\4" }, { 7, "\2" } })
    assert_eq(C4Driver.repair.active, false, "a wrong code ends the attempt")
    assert_eq(C4Driver.repair.lost, true, "still unpaired")
    assert_eq(env.saved, nil, "nothing is overwritten")
    ReceivedFromProxy(5001, "SELECT", {})
    assert_eq(#env.sockets, 2, "leftover presses don't ask again")
    env.now = env.now + 5000
    ReceivedFromProxy(5001, "SELECT", {})
    assert_eq(#env.sockets, 3, "a later press does")
    env.show_code()
    local socket = env.sockets[3]
    socket._OnDisconnect(socket, 0, "")
    assert_eq(C4Driver.repair.active, false, "the Apple TV giving up ends the attempt")
    env.now = env.now + 5000
    ReceivedFromProxy(5001, "SELECT", {})
    env.timers[C4Driver.repair.timer]()
    assert_eq(C4Driver.repair.active, false, "so does the timeout")
    assert_eq(Companion.client, nil, "no half-paired client is left")

    ReceivedFromProxy(5001, "ON", {})
    env.verify()
    env.reply("PV_NEXT", { { 6, "\4" } })
    Companion.client:set_state("SESSION_ACTIVE")
    assert_eq(C4Driver.repair.lost, false, "the old pairing working again clears it")
  end)
end

function tests.repair_takes_the_code_from_the_arrows()
  with_repair(function(env, C4Driver, Companion)
    local function press(command, times)
      for _ = 1, times or 1 do
        ReceivedFromProxy(5001, command, { BEGIN = "1" })
        ReceivedFromProxy(5001, "END_" .. command, { DURATION = "80" })
      end
    end
    local function title() return C4Driver.MSP.now_playing().title end
    env.verify(2)
    press("DOWN")
    press("ENTER")
    press("DOWN")
    assert_eq(C4Driver.repair.digits, "", "presses before the code is shown don't count")
    env.show_code()
    assert_eq(title(), "Code: [0] _ _ _", "the screen shows the digit to change")
    press("UP", 4)
    assert_eq(title(), "Code: [4] _ _ _", "up")
    press("ENTER")
    press("DOWN")
    assert_eq(title(), "Code: 4 [9] _ _", "down wraps around")
    press("RIGHT")
    press("LEFT")
    assert_eq(title(), "Code: 4 [9] _ _", "left goes back")
    press("SELECT")
    press("SELECT")
    press("UP", 2)
    assert_eq(title(), "Code: 4 9 0 [2]", "the last digit")
    local submitted
    local submit = Companion.client.pair_setup_submit_pin
    Companion.client.pair_setup_submit_pin = function(self, pin) submitted = pin; return submit(self, pin) end
    press("ENTER")
    assert_eq(submitted, "4902", "the code")
    assert_eq(#env.pressed, 0, "no press reaches the Apple TV as a button")
    env.finish_pairing()
    assert_eq(C4Driver.repair.lost, false, "paired")
  end)
end

function tests.repair_starts_from_play_pause_and_stop()
  for _, command in ipairs({ "PLAY", "PAUSE", "STOP" }) do
    with_repair(function(env, C4Driver, Companion)
      env.verify(2)
      Companion.sent_messages = {}
      ReceivedFromProxy(5001, "START_" .. command, {})
      ReceivedFromProxy(5001, "END_" .. command, {})
      assert_eq(C4Driver.repair.active, true, command .. " starts pairing")
      assert_eq(#Companion.sent_messages, 0, command .. " is not sent as a media command")
    end)
  end
end

function tests.repair_ignores_other_pair_verify_errors()
  with_repair(function(env, C4Driver, Companion)
    env.verify(7)
    assert_eq(Companion.client.state, "ERROR", "busy is an error")
    assert_eq(C4Driver.repair.lost, false, "not a lost pairing")
    ReceivedFromProxy(5001, "UP", {})
    assert_eq(env.pressed[1], "UP", "buttons go on as before")
  end)
end

function tests.a_rejected_command_leaves_the_session_usable()
  local writes = {}
  local client = launch_test_client(writes)
  local request = client:send_or_queue_opack("_hidC", { _hidC = 1, _hBtS = 1 }, 2)
  client:handle_frame({ frame_type = Driver.CompanionFrame.E_OPACK,
    payload = Driver.OPACK.encode({ _t = 3, _x = request._x, _em = "nope" }) })
  assert_eq(client.state, "SESSION_ACTIVE", "state after a rejection")
  client:send_or_queue_opack("_hidC", { _hidC = 2, _hBtS = 1 }, 2)
  assert_eq(#writes, 2, "the next press is sent")
  assert_eq(#client.pending_commands, 0, "and not queued")
end

function tests.a_rejected_startup_step_does_not_stall_startup()
  local client = launch_test_client()
  local advanced = 0
  client.send_next_startup_step = function() advanced = advanced + 1 end
  for _, start in ipairs({ "send_system_info", "start_touch", "start_text_input" }) do
    local request = client[start](client) or { _x = Driver.Companion.tx }
    client:handle_response({ _t = 3, _x = request._x, _em = "nope" })
  end
  assert_eq(advanced, 3, "each step moves on")

  local request = client:start_session()
  local ok, err = pcall(client.handle_response, client, { _t = 3, _x = request._x, _em = "nope" })
  assert_eq(ok, false, "a refused session is an error, so the socket closes")
  assert(tostring(err):find("_sessionStart rejected", 1, true), "names the step")
end

function tests.room_on_reconnects_after_any_kind_of_drop()
  local Companion, C4Driver = Driver.Companion, Driver.C4Driver
  local saved_client, saved_connect, saved_monitor = Companion.client, C4Driver.connect_companion,
    C4Driver.ensure_airplay_monitor_for_room
  local connects = 0
  C4Driver.connect_companion = function() connects = connects + 1 end
  C4Driver.ensure_airplay_monitor_for_room = function() end
  local ok, err = pcall(function()
    Companion.client = Driver.CompanionClient.new({})
    for _, state in ipairs({ "DISCONNECTED", "ERROR" }) do
      Companion.client:set_state(state, "reset by peer")
      ReceivedFromProxy(5001, "ON", {})
    end
    assert_eq(connects, 2, "reconnects")
    Companion.client:set_state("SESSION_ACTIVE")
    ReceivedFromProxy(5001, "ON", {})
    assert_eq(connects, 2, "leaves a live session alone")
  end)
  Companion.client, C4Driver.connect_companion, C4Driver.ensure_airplay_monitor_for_room =
    saved_client, saved_connect, saved_monitor
  if not ok then error(err, 0) end
end

function tests.two_rooms_launching_mini_apps_both_return()
  local saved_timer, saved_sources = SetTimer, Driver.C4MiniApps.room_sources
  local armed, rooms = {}, {}
  SetTimer = function(name, _, callback) armed[name] = callback end
  C4 = {
    GetDeviceID = function() return 10 end,
    GetBoundConsumerDevices = function() return { [201] = "proxy" } end,
    SendToDevice = function(_, room) rooms[#rooms + 1] = room end,
  }
  Driver.C4MiniApps.room_sources = { [11] = 301, [12] = 302 }
  Driver.C4MiniApps.reselect_passthrough_if_needed(301)
  Driver.C4MiniApps.reselect_passthrough_if_needed(302)
  for _, callback in pairs(armed) do callback() end
  SetTimer, Driver.C4MiniApps.room_sources = saved_timer, saved_sources
  Driver.C4MiniApps.active_handoff_timers = {}
  table.sort(rooms)
  assert_eq(table.concat(rooms, ","), "11,12", "rooms returned")
end

function tests.changing_the_address_moves_live_connections()
  local Companion, AirPlay, C4Driver = Driver.Companion, Driver.AirPlay, Driver.C4Driver
  local saved = { Companion.client, AirPlay.port, AirPlay.monitor_enabled, C4Driver.connect_companion,
    C4Driver.schedule_airplay_monitor_start, C4Driver.properties_replayed }
  local connects, monitors = 0, 0
  C4Driver.connect_companion = function() connects = connects + 1 end
  C4Driver.schedule_airplay_monitor_start = function() monitors = monitors + 1 end
  Properties = {}
  local ok, err = pcall(function()
    Companion.client = Driver.CompanionClient.new({ host = "10.0.0.1", credentials = {} })
    AirPlay.port, AirPlay.monitor_enabled = 7001, true
    C4Driver.properties_replayed = false
    OPC.Apple_TV_Address("10.0.0.2")
    assert(Companion.client, "the replay at startup is ignored")
    C4Driver.properties_replayed = true
    OPC.Apple_TV_Address("10.0.0.1")
    assert(Companion.client, "the same address is ignored")
    OPC.Apple_TV_Address("10.0.0.2")
    assert_eq(Companion.client, nil, "old client dropped")
    assert_eq(AirPlay.port, nil, "old AirPlay port forgotten")
    assert_eq(connects .. "," .. monitors, "1,1", "both connections restart")
  end)
  Companion.client, AirPlay.port, AirPlay.monitor_enabled = saved[1], saved[2], saved[3]
  C4Driver.connect_companion, C4Driver.schedule_airplay_monitor_start = saved[4], saved[5]
  C4Driver.properties_replayed = saved[6]
  if not ok then error(err, 0) end
end

function tests.project_changes_refresh_the_room_list()
  local C4Driver = Driver.C4Driver
  local saved_timer, saved_events, saved_register = SetTimer, C4SystemEvents, Driver.C4MiniApps.register_rooms
  local registered, armed, refreshed = {}, {}, 0
  C4SystemEvents = { OnPIP = 6, OnItemAdded = 7, OnItemRemoved = 11 }
  C4 = { RegisterSystemEvent = function(_, id) registered[#registered + 1] = id end }
  Driver.C4MiniApps.register_rooms = function() refreshed = refreshed + 1 end
  SetTimer = function(name, _, callback) armed[name] = callback end
  local ok, err = pcall(function()
    C4Driver.watch_project(true)
    assert_eq(table.concat(registered, ","), "6,7,11", "registered events")
    OnSystemEvent('<event name="OnItemAdded"/>')
    OnSystemEvent('<event name="OnItemAdded"/>')
    assert_eq(refreshed, 0, "waits for changes to settle")
    armed[C4Driver.project_refresh_timer]()
    assert_eq(refreshed, 1, "refreshes once")
  end)
  SetTimer, C4SystemEvents, Driver.C4MiniApps.register_rooms = saved_timer, saved_events, saved_register
  if not ok then error(err, 0) end
end

function tests.a_queued_double_tap_stays_double()
  local saved = Driver.Companion.client
  local client = Driver.CompanionClient.new({})
  client.connecting = true
  Driver.Companion.client = client
  Driver.Companion.button_action("HOME", "double")
  Driver.Companion.button_action("HOME", "double")
  Driver.Companion.client = saved
  local states = {}
  for _, item in ipairs(client.pending_commands) do states[#states + 1] = item.content._hBtS end
  assert_eq(table.concat(states, ","), "1,2,1,2", "one double tap, however often it was pressed")
end

function tests.msp_updates_cost_the_same_in_any_size_of_project()
  with_msp_c4(function(env, sent)
    local lookups, consumers = 0, C4.GetBoundConsumerDevices
    C4.GetBoundConsumerDevices = function(...) lookups = lookups + 1; return consumers(...) end
    for room = 100, 199 do Driver.C4MiniApps.room_sources[room] = 999 end
    Driver.C4Driver.handle_airplay_mrp_update({ app_bundle = "com.hulu.plus", title = "Pilot", playback_state = 1 })
    assert(lookups <= 2, "proxy lookups: " .. lookups)
    assert_eq(#sent("UPDATE_MEDIA_INFO"), 3, "one bar for the device and one per watching room")

    env.proxy = {}
    Driver.C4Driver.handle_airplay_mrp_update({ title = "Pilot", album = "Season 1", playback_state = 1 })
    assert_eq(sent("UPDATE_MEDIA_INFO")[1].params.LINE3, "Season 1", "a late album is shown")

    env.proxy = {}
    ReceivedFromProxy(5001, "GetQueue", { NAVID = "nav1", ROOMID = "11", SEQ = "5" })
    for _, event in ipairs(sent("SEND_EVENT")) do assert_eq(event.params.NAVID, "nav1", "only the asker") end
    assert_eq(#sent("UPDATE_MEDIA_INFO"), 1, "only its room's bar")
  end)
end

function tests.airplay_data_channel_accepts_large_frames_and_refuses_absurd_ones()
  local client = Driver.AirPlayDataChannelClient.new({ output_key = "o", input_key = "i",
    transport = { Write = function() end } })
  client.session.decrypt = function(_, data) return data end
  client.send_reply = function() end
  local handled
  client.handle_payload = function(_, _, _, payload) handled = #payload end
  local frame = client:encode_message("sync", "comm", 1, string.rep("x", 100000))
  for i = 1, #frame, 4096 do client:receive(frame:sub(i, i + 4095)) end
  assert_eq(handled, 100000, "a frame over 64 KB arrives")
  local ok = pcall(client.receive, client, Driver.Bytes.uint_be(0x10000000, 4) .. string.rep("\0", 28))
  assert_eq(ok, false, "a frame over the limit is refused")
end

local YOUTUBE, NETFLIX = "com.google.ios.youtube", "com.netflix.Netflix"

local function with_players(body)
  local PB, C4Driver = Driver.PB, Driver.C4Driver
  local function client(bundle) return bundle and PB.field_string(2, bundle) or "" end
  local function path(bundle, player)
    return PB.field_message(2, client(bundle)) .. PB.field_message(3, PB.field_string(1, player or "main"))
  end
  local function receive(kind, field, inner)
    local update = PB.extract_protocol_update(PB.field_varint(1, kind) .. PB.field_message(field, inner))
    if update then C4Driver.handle_airplay_mrp_update(update) end
  end
  local tv = {
    active = function(bundle) receive(46, 50, PB.field_message(1, client(bundle))) end,
    active_player = function(bundle, player) receive(47, 51, PB.field_message(1, path(bundle, player))) end,
    removed = function(bundle) receive(53, 57, PB.field_message(1, client(bundle))) end,
    client_info = function(bundle) receive(55, 59, PB.field_message(1, client(bundle))) end,
    state = function(bundle, title, state, player)
      receive(4, 9, (title and PB.field_message(1, PB.field_string(9, title)) or "") ..
        PB.field_varint(6, state) .. PB.field_message(9, path(bundle, player)))
    end,
  }
  with_msp_c4(function(env, sent, events)
    Driver.Companion.current_app = nil
    local flags = Driver.Companion.media_flags
    Driver.Companion.media_flags = nil
    function tv.controls(value)
      C4Driver.handle_companion_message({ _i = "_iMC", _c = { _mcF = value } })
    end
    local app_list = Driver.Companion.app_list
    Driver.Companion.app_list = { [YOUTUBE] = "YouTube", [NETFLIX] = "Netflix" }
    local saved, clock = C4Driver.now_ms, 100000
    C4Driver.now_ms = function() return clock end
    function tv.wait(ms) clock = clock + ms end
    function tv.card()
      local bars = sent("UPDATE_MEDIA_INFO", 5001)
      return bars[#bars].params.LINE1
    end
    local ok, err = pcall(body, tv, env, events)
    C4Driver.now_ms = saved
    Driver.Companion.app_list = app_list
    Driver.Companion.media_flags = flags
    if not ok then error(err, 0) end
  end)
end

local function press_remote(tv, command, tap)
  local button, held = Driver.Companion.button, Driver.Companion.held_button
  Driver.Companion.button = function() return "sent" end
  Driver.Companion.held_button = nil
  if tap then
    ReceivedFromProxy(5001, command, {})
  else
    ReceivedFromProxy(5001, command, { BEGIN = "1" })
    tv.wait(120)
    ReceivedFromProxy(5001, "END_" .. command, { DURATION = "120" })
  end
  Driver.Companion.button, Driver.Companion.held_button = button, held
end

local function browse_after_playback(tv)
  tv.controls(1855)
  tv.active(YOUTUBE)
  tv.state(YOUTUBE, "Live show", 1)
  tv.state(NETFLIX, "Yesterday", 2)
  press_remote(tv, "BACK")
  tv.active(NETFLIX)
  tv.controls(256)
  assert_eq(tv.card(), "Apple TV")
end

function tests.select_and_a_new_paused_player_leave_the_remote_idle()
  for _, tap in ipairs({true, false}) do
    with_players(function(tv)
      local bundle = "com.apple.TVWatchList"
      Driver.Companion.app_list[bundle] = "TV"
      tv.controls(256)
      tv.client_info("com.apple.TVAirPlay")
      tv.state("com.apple.TVAirPlay", nil, 2)
      press_remote(tv, "SELECT", tap)
      tv.wait(780)
      tv.active_player(bundle, "main")
      tv.wait(720)
      tv.client_info(bundle)
      tv.state(bundle, nil, 2)
      assert_eq(tv.card(), "Apple TV")
      assert_eq(Driver.C4Driver.variables.CURRENT_APP_ID, "")
      tv.active(NETFLIX)
      tv.state(NETFLIX, "Yesterday", 2)
      assert_eq(tv.card(), "Apple TV")
      Driver.C4Driver.players.connection_reset()
      assert_eq(tv.card(), "Apple TV")
    end)
  end
end

function tests.select_rejects_known_late_ambiguous_and_reconnected_clients()
  for _, mode in ipairs({"known", "late", "ambiguous", "reset"}) do
    with_players(function(tv)
      browse_after_playback(tv)
      press_remote(tv, "BACK")
      press_remote(tv, "SELECT")
      local bundle = mode == "known" and NETFLIX or "com.apple.TVWatchList"
      if mode == "late" then tv.wait(3000) end
      if mode == "ambiguous" then tv.client_info("other") end
      if mode == "reset" then Driver.C4Driver.players.connection_reset() end
      tv.active_player(bundle, "main")
      tv.state(bundle, "Old", 2)
      assert_eq(tv.card(), "Apple TV", mode)
    end)
  end
end

function tests.browsing_blocks_replayed_play_until_explicit_resume()
  with_players(function(tv)
    browse_after_playback(tv)
    tv.controls(1855)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, nil, 1)
    press_remote(tv, "BACK")
    tv.state(YOUTUBE, "Live show", 1)
    assert_eq(tv.card(), "Apple TV")
    tv.state(YOUTUBE, nil, 2)
    press_remote(tv, "SELECT")
    tv.state(YOUTUBE, nil, 1)
    assert_eq(tv.card(), "Live show")
  end)
end

function tests.repeated_back_leaves_browsing_and_a_delayed_resume_restores_the_game()
  with_players(function(tv)
    local hbo = "com.wbd.stream"
    Driver.Companion.app_list[hbo] = "HBO Max"
    tv.controls(1855)
    tv.active(hbo)
    tv.state(hbo, "Avalanche at Mammoth", 1)
    press_remote(tv, "BACK")
    tv.controls(256)
    assert_eq(tv.card(), "Apple TV")
    assert_eq(Properties["Play State"], "Playing")
    tv.state(hbo, "Avalanche at Mammoth", 1)
    press_remote(tv, "BACK")
    assert_eq(tv.card(), "Apple TV")
    tv.state(hbo, nil, 2)
    press_remote(tv, "BACK")
    assert_eq(tv.card(), "Apple TV")
    assert_eq(Driver.C4Driver.variables.CURRENT_APP_ID, "")
    tv.state(hbo, "Avalanche at Mammoth", 2)
    assert_eq(tv.card(), "Apple TV")
    press_remote(tv, "SELECT")
    tv.wait(8000)
    tv.controls(1855)
    tv.state(hbo, nil, 1)
    assert_eq(tv.card(), "Avalanche at Mammoth")
  end)
end

local function resume_before_controls(tv)
  tv.controls(1855)
  tv.active(YOUTUBE)
  tv.state(YOUTUBE, "Game", 1)
  press_remote(tv, "BACK")
  tv.state(YOUTUBE, nil, 2)
  tv.controls(256)
  tv.wait(10000)
  press_remote(tv, "SELECT")
  tv.state(YOUTUBE, nil, 1)
  assert_eq(tv.card(), "Apple TV")
  assert_eq(Properties["Play State"], "Playing")
end

function tests.resume_before_controls_restores_only_the_current_session()
  with_players(function(tv)
    resume_before_controls(tv)
    tv.active(YOUTUBE)
    tv.active_player(YOUTUBE, "main")
    assert_eq(tv.card(), "Apple TV")
    tv.controls(1855)
    assert_eq(tv.card(), "Game")
    assert_eq(Driver.C4Driver.variables.CURRENT_APP_ID, YOUTUBE)
  end)
end

function tests.late_controls_cannot_revive_a_cancelled_resume()
  local cases = {
    home = function() Driver.C4Driver.players.home_pressed() end,
    display = function() Driver.C4Driver.set_attention_state(4) end,
    disconnect = function() Driver.C4Driver.players.connection_reset() end,
    deselect = function(tv) tv.active() end,
    switch = function(tv) tv.active(NETFLIX) end,
    player = function(tv) tv.active_player(YOUTUBE, "menu") end,
    expired = function(tv) tv.wait(3000) end,
    paused = function(tv) tv.state(YOUTUBE, nil, 2) end,
    stopped = function(tv) tv.state(YOUTUBE, nil, 3) end,
    back = function(tv) press_remote(tv, "BACK") end,
  }
  for name, cancel in pairs(cases) do
    with_players(function(tv)
      Driver.C4Driver.players.forget()
      resume_before_controls(tv)
      cancel(tv)
      tv.controls(1855)
      assert_eq(tv.card(), "Apple TV", name)
    end)
  end
end

function tests.selected_paused_snapshot_survives_connect_and_titleless_resume()
  for _, selected_first in ipairs({true, false}) do
    with_players(function(tv)
      tv.controls(1855)
      Driver.C4Driver.players.connection_reset()
      if selected_first then tv.active(YOUTUBE) end
      tv.state(YOUTUBE, "Paused film", 2)
      if not selected_first then tv.active(YOUTUBE) end
      assert_eq(tv.card(), "Paused film")
      tv.wait(3600000)
      tv.state(YOUTUBE, nil, 1)
      assert_eq(tv.card(), "Paused film")
    end)
  end
end

function tests.companion_disconnect_preserves_the_airplay_session()
  with_players(function(tv)
    local driver, companion = Driver.C4Driver, Driver.Companion
    local connected = companion.session_connected
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Film", 1)
    companion.session_connected = true
    driver.note_companion_session("DISCONNECTED")
    companion.session_connected = connected
    assert_eq(tv.card(), "Film")
    tv.state(YOUTUBE, nil, 2)
    assert_eq(tv.card(), "Film")
    driver.players.connection_reset()
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.title_just_before_play_is_kept_for_the_same_player()
  with_players(function(tv)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Film", 0)
    assert_eq(tv.card(), "Apple TV")
    tv.wait(150)
    tv.state(YOUTUBE, nil, 1)
    assert_eq(tv.card(), "Film")
  end)
end

function tests.new_item_title_can_precede_play_on_the_same_player()
  with_players(function(tv)
    local function update(id, title, state)
      Driver.C4Driver.handle_airplay_mrp_update({client=YOUTUBE, app_bundle=YOUTUBE, player="main",
        item_id=id, title=title, playback_state=state})
    end
    tv.active(YOUTUBE)
    update("1", "First", 1)
    update("2", "Second")
    assert_eq(tv.card(), "First")
    update("2", nil, 1)
    assert_eq(tv.card(), "Second")
  end)
end

function tests.title_before_client_switch_requires_a_recent_matching_player()
  for _, mode in ipairs({"match", "expired", "different player", "different item"}) do
    with_players(function(tv)
      tv.active(NETFLIX)
      tv.state(NETFLIX, "First", 1)
      local function update(player, item, title, state)
        Driver.C4Driver.handle_airplay_mrp_update({client=YOUTUBE, app_bundle=YOUTUBE, player=player,
          item_id=item, title=title, playback_state=state})
      end
      update("main", "two", "Second")
      assert_eq(tv.card(), "First")
      tv.active(YOUTUBE)
      tv.wait(mode == "expired" and 3000 or 200)
      update(mode == "different player" and "other" or "main", mode == "different item" and "three" or "two", nil, 1)
      assert_eq(tv.card(), mode == "match" and "Second" or "YouTube", mode)
    end)
  end
end

function tests.unselected_titles_cannot_replace_playback_or_populate_an_idle_snapshot()
  with_players(function(tv)
    tv.state(YOUTUBE, "Game", 1)
    tv.state(NETFLIX, "Yesterday", 0)
    assert_eq(tv.card(), "Game")
    Driver.C4Driver.players.connection_reset()
    tv.controls(256)
    tv.state(NETFLIX, "Yesterday", 0)
    assert_eq(tv.card(), "Apple TV")
    assert_eq(Driver.C4Driver.variables.CURRENT_APP_ID, "")
  end)
end

function tests.paused_title_corrections_require_matching_content()
  with_players(function(tv)
    tv.controls(1855)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Game", 1)
    tv.state(YOUTUBE, nil, 2)
    tv.state(YOUTUBE, "Yesterday", 2)
    assert_eq(tv.card(), "Game")
    local function update(title, state, id)
      Driver.C4Driver.handle_airplay_mrp_update({client=YOUTUBE, app_bundle=YOUTUBE, player="main",
        playback_state=state, title=title, item_id=id})
    end
    update("Game", 1, "today")
    update("Yesterday", 2)
    assert_eq(tv.card(), "Game")
    update("Game corrected", 2, "today")
    assert_eq(tv.card(), "Game corrected")
    update("Yesterday", 2, "old")
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.delayed_select_resume_after_browsing_does_not_require_a_new_title()
  with_players(function(tv)
    browse_after_playback(tv)
    press_remote(tv, "BACK")
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, nil, 2)
    press_remote(tv, "SELECT")
    tv.wait(8500)
    tv.controls(1855)
    tv.state(YOUTUBE, nil, 1)
    assert_eq(tv.card(), "Live show")
  end)
end

function tests.home_clears_a_browsing_card_even_when_a_preview_reports_playing()
  with_players(function(tv)
    browse_after_playback(tv)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, nil, 1)
    Driver.C4Driver.players.home_pressed()
    assert_eq(tv.card(), "Apple TV")
    assert_eq(Driver.Companion.proxy_play_state, "PLAY")
  end)
end

function tests.only_advancing_playback_of_the_same_item_resumes_after_back()
  with_players(function(tv)
    local function position(elapsed, rate, title)
      Driver.C4Driver.handle_airplay_mrp_update({client=YOUTUBE, app_bundle=YOUTUBE, player="main",
        item_id="game", playback_state=1, title=title, elapsed=elapsed, rate=rate})
    end
    tv.controls(1855)
    tv.active(YOUTUBE)
    position(20, 1, "Game")
    press_remote(tv, "BACK")
    tv.state(YOUTUBE, nil, 2)
    tv.controls(256)
    tv.state(YOUTUBE, "Old title", 2)
    tv.controls(1855)
    position(20, 1)
    position(21, 0)
    assert_eq(tv.card(), "Apple TV")
    position(22, 1)
    assert_eq(tv.card(), "Game")
  end)
end

function tests.metadata_reconnect_preserves_background_playback_protection()
  with_players(function(tv)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Music", 1)
    Driver.C4Driver.set_attention_state(2)
    Driver.C4Driver.players.connection_reset()
    assert_eq(tv.card(), "Apple TV")
    assert_eq(Driver.Companion.proxy_play_state, "PLAY")
  end)
end

function tests.player_identity_change_drops_title_and_ignores_old_artwork()
  with_players(function(tv)
    tv.active(YOUTUBE)
    local function update(id, state, title, partial)
      Driver.C4Driver.handle_airplay_mrp_update({client=YOUTUBE, app_bundle=YOUTUBE, player="main",
        item_id=id, playback_state=state, title=title, partial=partial, rate=1})
    end
    update("old", 2, "Yesterday")
    assert_eq(tv.card(), "Yesterday", "the initially selected paused item is visible")
    update("old", 1, "Yesterday")
    update("next", 1)
    update("old", nil, "Yesterday", true)
    assert_eq(tv.card(), "YouTube")
    update("next", nil, "Today", true)
    assert_eq(tv.card(), "Today")
  end)
end

function tests.reconnect_forgets_current_program_and_rejects_snapshot_replay()
  with_players(function(tv)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Yesterday", 1)
    Driver.C4Driver.players.connection_reset()
    assert_eq(tv.card(), "Apple TV")
    tv.controls(256)
    tv.state(YOUTUBE, "Yesterday", 2)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Yesterday", 2)
    assert_eq(tv.card(), "Apple TV")
    tv.state(YOUTUBE, nil, 1)
    assert_eq(tv.card(), "YouTube")
  end)
end

function tests.playing_before_client_selection_is_valid_only_while_fresh()
  for _, delay in ipairs({100, 60000}) do
    with_players(function(tv)
      tv.active(NETFLIX)
      tv.state(NETFLIX, "Film", 1)
      tv.state(YOUTUBE, "Clip", 1)
      assert_eq(tv.card(), "Film")
      tv.wait(delay)
      tv.active(YOUTUBE)
      assert_eq(tv.card(), delay == 100 and "Clip" or "Apple TV")
    end)
  end
end

function tests.reboot_stays_idle_through_the_first_player_snapshot()
  with_players(function(tv)
    browse_after_playback(tv)
    local driver = Driver.C4Driver
    driver.players.connection_reset()
    assert_eq(tv.card(), "Apple TV", "forget the browsing app immediately")
    assert_eq(driver.variables.CURRENT_APP, "")
    assert_eq(driver.variables.CURRENT_APP_ID, "")
    assert_eq(driver.variables.TITLE, "")
    Driver.Companion.media_flags = nil
    tv.client_info("com.apple.TVMusic")
    tv.client_info("com.apple.podcasts")
    tv.client_info("com.apple.TVAirPlay")
    tv.state("com.apple.TVAirPlay", nil, 2)
    tv.active_player("com.apple.TVAirPlay", "main")
    assert_eq(tv.card(), "Apple TV", "an unselected paused player cannot replace the menu")
    tv.controls(256)
    tv.active_player("com.apple.TVWatchList", "main")
    tv.client_info("com.apple.TVWatchList")
    tv.state("com.apple.TVWatchList", nil, 2)
    assert_eq(tv.card(), "Apple TV")
    assert_eq(driver.variables.CURRENT_APP_ID, "")
    tv.controls(1795)
    tv.active(NETFLIX)
    tv.state(NETFLIX, "New video", 1)
    assert_eq(tv.card(), "New video")
  end)
end

function tests.companion_disconnect_stays_idle_before_airplay_retries()
  with_players(function(tv)
    browse_after_playback(tv)
    local driver = Driver.C4Driver
    local connected = Driver.Companion.session_connected
    Driver.Companion.session_connected = true
    driver.note_companion_session("DISCONNECTED")
    Driver.Companion.session_connected = connected
    assert_eq(tv.card(), "Apple TV")
    assert_eq(driver.variables.CURRENT_APP_ID, "")
    driver.players.connection_reset()
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.confirmed_launch_after_back_survives_a_monitor_reconnect()
  with_players(function(tv)
    browse_after_playback(tv)
    Driver.Companion.launch.pending = {target = NETFLIX, attempts = 1}
    Driver.C4Driver.confirm_launch(NETFLIX, "ack")
    Driver.C4Driver.players.connection_reset()
    assert_eq(tv.card(), "Netflix")
    assert_eq(Driver.C4Driver.variables.CURRENT_APP_ID, NETFLIX)
  end)
end

function tests.back_from_video_clears_the_card_through_a_paused_client_switch()
  for _, controls_first in ipairs({true, false}) do
    with_players(function(tv)
      tv.controls(1843)
      tv.active(YOUTUBE)
      tv.active_player(YOUTUBE, "video")
      tv.state(YOUTUBE, "Live show", 1, "video")
      tv.state(YOUTUBE, nil, 2, "menu")
      tv.state(NETFLIX, "Yesterday", 2)
      press_remote(tv, "BACK")
      tv.wait(150)
      if controls_first then tv.controls(256) end
      tv.active(NETFLIX)
      if not controls_first then tv.controls(256) end
      tv.wait(700)
      tv.state(YOUTUBE, nil, 2, "video")
      tv.active_player(YOUTUBE, "menu")
      tv.client_info(NETFLIX)
      tv.state(NETFLIX, "Yesterday", 2)
      assert_eq(tv.card(), "Apple TV")
      assert_eq(Driver.C4Driver.variables.CURRENT_APP_ID, "")
      assert_eq(Driver.C4Driver.variables.TITLE, "")
      assert_eq(Properties["Play State"], "Paused")
      tv.controls(1795)
      tv.state(NETFLIX, "New program", 1)
      assert_eq(tv.card(), "New program")
      assert_eq(Driver.C4Driver.variables.CURRENT_APP_ID, NETFLIX)
    end)
  end
end

function tests.back_from_pause_keeps_title_until_controls_disappear()
  with_players(function(tv)
    tv.controls(1855)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Live show", 1)
    tv.state(YOUTUBE, nil, 2)
    press_remote(tv, "CANCEL")
    assert_eq(tv.card(), "Live show")
    tv.controls(256)
    assert_eq(tv.card(), "Apple TV")
    tv.state(YOUTUBE, "Late title", 2)
    assert_eq(tv.card(), "Apple TV")
    Driver.C4Driver.players.home_pressed()
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.back_does_not_pin_an_app_after_a_later_switch()
  with_players(function(tv)
    tv.controls(1855)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Live show", 1)
    tv.state(NETFLIX, "Old show", 2)
    press_remote(tv, "EXIT")
    tv.wait(5000)
    tv.active(NETFLIX)
    tv.controls(256)
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.single_back_tap_with_deselection_shows_the_device()
  with_players(function(tv)
    tv.controls(1855)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Program", 1)
    press_remote(tv, "EXIT", true)
    tv.active()
    assert_eq(tv.card(), "Apple TV")
    assert_eq(Properties["Play State"], "Stopped")
    Driver.C4Driver.set_attention_state(4)
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.back_to_home_while_playing_does_not_pin_the_app()
  with_players(function(tv)
    tv.controls(1855)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Program", 1)
    press_remote(tv, "BACK")
    Driver.C4Driver.set_attention_state(4)
    tv.controls(256)
    tv.state(YOUTUBE, nil, 2)
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.only_confirmed_launch_shows_an_app_between_stop_and_home()
  with_players(function(tv)
    tv.controls(1855)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Live show", 1)
    press_remote(tv, "BACK")
    tv.state(YOUTUBE, nil, 3)
    assert_eq(tv.card(), "Apple TV")
    assert_eq(Driver.C4Driver.variables.TITLE, "")
    Driver.Companion.launch.pending = { target = NETFLIX, attempts = 1 }
    Driver.C4Driver.confirm_launch(NETFLIX, "ack")
    assert_eq(tv.card(), "Netflix")
    tv.wait(11000)
    Driver.C4Driver.set_attention_state(4)
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.menu_switch_suppresses_cached_titles_in_either_order()
  for _, controls_first in ipairs({true, false}) do
    with_players(function(tv, env)
      tv.controls(1855)
      tv.active(YOUTUBE)
      tv.state(NETFLIX, "Old program", 2)
      tv.state(YOUTUBE, "Current program", 1)
      local mark = #env.proxy
      if controls_first then tv.controls(256) end
      tv.active(NETFLIX)
      tv.state(YOUTUBE, nil, 2)
      if not controls_first then tv.controls(256) end
      tv.client_info(NETFLIX)
      tv.active_player(NETFLIX, "main")
      tv.state(NETFLIX, "Old program", 2)
      assert_eq(tv.card(), "Apple TV")
      assert_eq(Properties["Current App"], "")
      assert_eq(Driver.C4Driver.variables.TITLE, "")
      assert_eq(Properties["Play State"], "Paused")
      for n = mark + 1, #env.proxy do
        local msg = env.proxy[n]
        if msg.command == "UPDATE_MEDIA_INFO" then assert(msg.params.LINE1 ~= "Old program") end
      end
      tv.controls(1855)
      tv.active(YOUTUBE)
      tv.state(YOUTUBE, nil, 1)
      assert_eq(tv.card(), "Current program")
    end)
  end
end

function tests.volume_only_hides_replayed_paused_snapshot_and_keeps_playing_media()
  with_players(function(tv)
    tv.controls(256)
    Driver.C4Driver.players.connection_reset()
    tv.active(NETFLIX)
    assert_eq(Driver.Companion.current_app, nil, "no transient app from snapshot selection")
    tv.client_info(NETFLIX)
    assert_eq(Driver.Companion.current_app, nil, "client info alone cannot identify the menu")
    tv.state(NETFLIX, "Yesterday", 2)
    assert_eq(tv.card(), "Apple TV")
    tv.state(NETFLIX, "Music", 1)
    assert_eq(tv.card(), "Music")
    tv.controls(256)
    assert_eq(tv.card(), "Music")
    tv.state(NETFLIX, nil, 2)
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.transport_controls_preserve_real_pauses_until_the_menu()
  for _, flags in ipairs({1795, 1855}) do
    with_players(function(tv)
      tv.controls(flags)
      tv.active(NETFLIX)
      tv.state(NETFLIX, "Current program", 1)
      tv.state(NETFLIX, nil, 2)
      tv.wait(3600000)
      assert_eq(tv.card(), "Current program")
      tv.controls(256)
      assert_eq(tv.card(), "Apple TV")
      tv.controls(flags)
      tv.state(NETFLIX, nil, 1)
      assert_eq(tv.card(), "Current program")
    end)
  end
end

function tests.confirmed_app_clears_on_back_or_a_conflicting_client_without_promoting_it()
  for _, action in ipairs({"back", "switch"}) do
    with_players(function(tv)
      tv.controls(256)
      Driver.Companion.launch.pending = { target = NETFLIX, attempts = 1 }
      Driver.C4Driver.confirm_launch(NETFLIX, "ack")
      assert_eq(tv.card(), "Netflix")
      tv.wait(11000)
      if action == "back" then
        press_remote(tv, "BACK")
      else
        tv.state(YOUTUBE, "Yesterday", 2)
        tv.active(YOUTUBE)
      end
      assert_eq(tv.card(), "Apple TV")
      assert_eq(Driver.C4Driver.variables.CURRENT_APP_ID, "")
    end)
  end
end

function tests.explicit_launch_preserves_app_name_without_reviving_cached_title()
  with_players(function(tv)
    tv.controls(256)
    tv.active(NETFLIX)
    tv.state(NETFLIX, "Yesterday", 2)
    Driver.Companion.launch.pending = { target = NETFLIX, attempts = 1 }
    Driver.C4Driver.confirm_launch(NETFLIX, "ack")
    tv.active(NETFLIX)
    tv.state(NETFLIX, "Yesterday", 2)
    assert_eq(tv.card(), "Netflix")
    tv.controls(1795)
    tv.state(NETFLIX, "Today", 1)
    assert_eq(tv.card(), "Today")
    tv.state(NETFLIX, nil, 2)
    assert_eq(tv.card(), "Today")
    tv.controls(256)
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.titleless_netflix_session_does_not_inherit_another_apps_metadata()
  with_players(function(tv)
    tv.controls(256)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Yesterday", 2)
    tv.active_player(NETFLIX, "main")
    tv.client_info(NETFLIX)
    tv.state(NETFLIX, nil, 2)
    tv.active(NETFLIX)
    tv.controls(1795)
    tv.state(NETFLIX, nil, 1)
    tv.state(NETFLIX, nil, 2)
    assert_eq(tv.card(), "Netflix")
    assert_eq(Driver.C4Driver.variables.TITLE, "")
    tv.controls(256)
    tv.active(YOUTUBE)
    assert_eq(tv.card(), "Apple TV")
  end)
end

function tests.a_background_app_does_not_replace_now_playing()
  with_players(function(tv)
    tv.active(NETFLIX)
    tv.state(NETFLIX, "Stranger Things", 1)
    tv.state(YOUTUBE, "Golf Highlights", 2)
    tv.client_info(YOUTUBE)
    assert_eq(tv.card(), "Stranger Things", "card")
    assert_eq(Properties["Current App"], "Netflix | " .. NETFLIX, "current app")
    assert_eq(Properties["Play State"], "Playing", "play state")
  end)
end

function tests.an_app_without_a_title_replaces_the_last_apps_title()
  with_players(function(tv)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Golf Highlights", 1)
    tv.active(NETFLIX)
    tv.state(NETFLIX, nil, 1)
    tv.state(YOUTUBE, "Golf Highlights", 2)
    assert_eq(tv.card(), "Netflix", "card names the app")
    assert_eq(Properties["Now Playing"], "", "old title cleared")
    tv.active(YOUTUBE)
    assert_eq(tv.card(), "Apple TV", "client selection alone cannot restore a background title")
    tv.state(YOUTUBE, "Golf Highlights", 2)
    assert_eq(tv.card(), "Apple TV", "replayed paused metadata is still historical")
    tv.state(YOUTUBE, nil, 1)
    assert_eq(tv.card(), "YouTube", "another app played since the previous session")
    tv.state(YOUTUBE, "New show", 1)
    tv.state(YOUTUBE, nil, 2)
    assert_eq(tv.card(), "New show", "confirmed pause retains the current title")
    assert_eq(Properties["Play State"], "Paused", "and its own play state")
  end)
end

function tests.launching_an_app_drops_the_last_apps_title_until_it_plays_again()
  with_players(function(tv)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Golf Highlights", 1)
    Driver.Companion.launch.pending = { target = NETFLIX, attempts = 1 }
    Driver.C4Driver.confirm_launch(NETFLIX, "ack")
    assert_eq(tv.card(), "Netflix", "launched app")
    tv.state(YOUTUBE, "Golf Highlights", 1)
    tv.state(YOUTUBE, "Golf Highlights", 2)
    assert_eq(tv.card(), "Netflix", "late YouTube updates are ignored")
    Driver.C4Driver.players.connection_reset()
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Golf Highlights", 2)
    assert_eq(tv.card(), "Netflix", "a reconnect does not bring it back")
    tv.state(YOUTUBE, "Golf Highlights", 1)
    assert_eq(tv.card(), "Golf Highlights", "playing again shows it")
  end)
end

function tests.a_background_update_does_not_cancel_a_launch()
  with_players(function(tv)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Golf Highlights", 1)
    Driver.Companion.launch.pending = { target = NETFLIX, attempts = 1 }
    tv.state(YOUTUBE, "Golf Highlights", 2)
    assert(Driver.Companion.launch.pending, "still launching")
    Driver.C4Driver.reset_launch("test")
  end)
end

function tests.a_deep_link_into_the_playing_app_follows_its_new_title()
  with_players(function(tv)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Golf Highlights", 1)
    Driver.Companion.launch.pending = { target = "youtube://watch/abc", attempts = 1 }
    Driver.C4Driver.confirm_launch("youtube://watch/abc", "ack")
    tv.state(YOUTUBE, "Top Gear", 1)
    assert_eq(tv.card(), "Top Gear", "new title")
  end)
end

function tests.the_home_screen_drops_a_paused_title_but_not_a_playing_one()
  with_players(function(tv)
    local display = Driver.C4Driver.set_attention_state
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Golf Highlights", 1)
    display(4)
    assert_eq(tv.card(), "Golf Highlights", "still playing")
    display(3)
    tv.state(YOUTUBE, "Golf Highlights", 2)
    display(4)
    assert_eq(tv.card(), "Apple TV", "paused title dropped")
    display(3)
    tv.state(YOUTUBE, "Golf Highlights", 2)
    assert_eq(tv.card(), "Apple TV", "stays dropped in another app")
    Driver.Companion.launch.pending = { target = NETFLIX, attempts = 1 }
    Driver.C4Driver.confirm_launch(NETFLIX, "ack")
    display(4)
    assert_eq(tv.card(), "Netflix", "Home during the confirmed launch is ignored")
    assert_eq(Driver.C4Driver.variables.CURRENT_APP_ID, NETFLIX)
    tv.wait(11000)
    display(3)
    display(4)
    assert_eq(tv.card(), "Apple TV")
    assert_eq(Driver.C4Driver.variables.CURRENT_APP_ID, "")
  end)
end

function tests.the_home_button_drops_a_paused_title()
  with_players(function(tv)
    local press = Driver.C4Driver.remote_button_action
    local saved_button = Driver.Companion.button
    Driver.Companion.button = function() return "sent" end
    local ok, err = pcall(function()
      Driver.Companion.attention_state = 3
      local function home(held_ms)
        press("HOME", "down")
        tv.wait(held_ms)
        press("HOME", "up")
      end
      tv.active(YOUTUBE)
      tv.state(YOUTUBE, "Golf Highlights", 1)
      tv.state(YOUTUBE, "Golf Highlights", 2)
      home(1500)
      assert_eq(tv.card(), "Golf Highlights", "a long press opens Control Center")
      press("HOME", "double")
      assert_eq(tv.card(), "Golf Highlights", "a double press opens the app switcher")
      ReceivedFromProxy(5001, "MENU", { BEGIN = "3293226183", DEVICE_ID = "832" })
      tv.wait(131)
      ReceivedFromProxy(5001, "END_MENU", { DEVICE_ID = "832", DURATION = "131" })
      assert_eq(tv.card(), "Apple TV", "paused title dropped")
      tv.state(YOUTUBE, "Golf Highlights", 2)
      assert_eq(tv.card(), "Apple TV", "stays dropped")
      tv.state(YOUTUBE, "Golf Highlights", 1)
      assert_eq(tv.card(), "Golf Highlights", "back when it plays again")

      home(130)
      assert_eq(tv.card(), "Golf Highlights", "kept while it still plays")
      tv.wait(1000)
      tv.state(YOUTUBE, "Golf Highlights", 2)
      assert_eq(tv.card(), "Apple TV", "dropped when leaving pauses it")

      tv.state(YOUTUBE, "Golf Highlights", 1)
      press("HOME")
      tv.wait(11000)
      tv.state(YOUTUBE, "Golf Highlights", 2)
      assert_eq(tv.card(), "Golf Highlights", "a later pause is not from Home")

      Driver.Companion.attention_state = 2
      press("HOME")
      assert_eq(tv.card(), "Golf Highlights", "Home only wakes the screensaver")
    end)
    Driver.Companion.button = saved_button
    Driver.Companion.held_button = nil
    if not ok then error(err, 0) end
  end)
end

function tests.a_removed_app_clears_now_playing()
  with_players(function(tv)
    tv.active(YOUTUBE)
    tv.state(YOUTUBE, "Golf Highlights", 2)
    tv.removed(YOUTUBE)
    assert_eq(tv.card(), "Apple TV", "card")
    assert_eq(Properties["Play State"], "Stopped", "play state")
    tv.active(NETFLIX)
    tv.active()
    assert_eq(tv.card(), "Apple TV", "no now playing app")
  end)
end

function tests.a_second_player_in_the_same_app_does_not_take_over()
  with_players(function(tv)
    tv.active(YOUTUBE)
    tv.active_player(YOUTUBE, "main")
    tv.state(YOUTUBE, "Golf Highlights", 1, "main")
    tv.state(YOUTUBE, "Preview", 2, "preview")
    assert_eq(tv.card(), "Golf Highlights", "main player")
    tv.active_player(YOUTUBE, "preview")
    assert_eq(tv.card(), "Apple TV", "a paused preview is not a confirmed program")
    tv.state(YOUTUBE, "Preview", 1, "preview")
    assert_eq(tv.card(), "Preview", "the new player actually started")
  end)
end

function tests.room_off_playback_checks_follow_the_selected_session_rules()
  with_players(function(tv)
    local P = Driver.C4Driver.players
    tv.controls(1855)
    tv.active("com.apple.TVMusic"); tv.state("com.apple.TVMusic", "Song", 1)
    assert_eq(P.any_playing(), true, "music playing")
    tv.active(NETFLIX); tv.state(NETFLIX, nil, 2)
    assert_eq(P.any_playing(), true, "music continues behind another app")
    tv.state("com.apple.TVMusic", nil, 2)
    assert_eq(P.any_playing(), false, "music paused behind another app")
    tv.state("com.apple.TVMusic", nil, 1)
    P.connection_reset()
    assert_eq(P.any_playing(), false, "stale play does not survive reconnect")
    tv.state("com.apple.TVMusic", nil, 5)
    assert_eq(P.any_playing(), true, "seeking counts")
    P.forget()
    assert_eq(P.any_playing(), false, "forget clears it")
    Driver.C4Driver.handle_airplay_mrp_update({ playback_state = 1 })
    assert_eq(P.any_playing(), true, "play without a client id")
  end)
end

function tests.reconnect_reports_from_background_apps_keep_the_remote_idle()
  with_players(function(tv)
    local prime = "com.amazon.aiv.AIVApp"
    Driver.Companion.app_list[prime] = "Prime Video"
    tv.controls(1855)
    tv.active(prime)
    tv.state(prime, "Live game", 1)
    Driver.C4Driver.players.connection_reset()
    for _, report in ipairs({ { YOUTUBE, "Yesterday", 2 }, { prime, nil, 2 }, { "com.apple.TVAirPlay", nil, 3 }, { NETFLIX, nil, 2 } }) do
      tv.state(report[1], report[2], report[3])
      assert_eq(tv.card(), "Apple TV")
    end
    tv.wait(20000)
    tv.state(prime, "Live game", 1)
    assert_eq(tv.card(), "Live game")
  end)
end

local names = {}
for name in pairs(tests) do
  names[#names + 1] = name
end
table.sort(names)

local passed, skipped = 0, 0
local failures = {}

for _, name in ipairs(names) do
  local saved_c4, saved_properties, saved_debug = C4, Properties, DEBUGPRINT
  Driver.C4Driver.MSP.forget_lookups()
  Driver.C4Driver.players.forget()
  local ok, err = pcall(tests[name])
  C4, Properties, DEBUGPRINT = saved_c4, saved_properties, saved_debug

  if ok then
    passed = passed + 1
    print("ok - " .. name)
  elseif tostring(err):match("requires lua%-openssl") or (not REAL_SHA512 and tostring(err):match("openssl")) then
    skipped = skipped + 1
    print("skip - " .. name .. " (requires lua-openssl)")
  else
    failures[#failures + 1] = { name = name, err = err }
    print("not ok - " .. name)
    print("  " .. tostring(err))
  end
end

print(string.format("\n%d passed, %d skipped, %d failed (of %d tests)",
  passed, skipped, #failures, #names))

if skipped > 0 then
  print("\nWARNING: " .. skipped .. " crypto tests did not run. " .. (REAL_SHA512
    and "They need the real lua-openssl module, so only the controller covers them."
    or "Run with luajit and OpenSSL installed (LIBCRYPTO=<path>) to cover most of them."))
end

if #failures > 0 then
  print("\nFAILURES:")
  for _, failure in ipairs(failures) do
    print("  " .. failure.name .. ": " .. tostring(failure.err))
  end
  os.exit(1)
end
