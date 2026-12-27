-- TLV8, Companion frames and OPACK.

local Bytes = require("apple_tv.shared").Bytes

local TLV8 = {}

function TLV8.encode_ordered(entries)
  local out = {}
  for _, entry in ipairs(entries) do
    local tag = entry[1]
    local value = entry[2]
    assert(type(tag) == "number" and tag >= 0 and tag <= 255, "TLV tag must be a byte")
    if type(value) == "number" then
      value = string.char(value)
    end
    assert(type(value) == "string", "TLV value must be a string or byte-sized number")

    local index = 1
    repeat
      local chunk = value:sub(index, index + 254)
      out[#out + 1] = string.char(tag, #chunk) .. chunk
      index = index + 255
    until index > #value
  end
  return table.concat(out)
end

function TLV8.encode(fields)
  local tags = {}
  for tag in pairs(fields) do
    tags[#tags + 1] = tag
  end
  table.sort(tags)

  local entries = {}
  for _, tag in ipairs(tags) do
    entries[#entries + 1] = { tag, fields[tag] }
  end
  return TLV8.encode_ordered(entries)
end

function TLV8.decode(data)
  local fields = {}
  local index = 1
  while index <= #data do
    local tag, length = data:byte(index, index + 1)
    assert(tag and length, "truncated TLV")
    local value_start = index + 2
    local value_end = value_start + length - 1
    assert(value_end <= #data, "truncated TLV value")
    local value = data:sub(value_start, value_end)
    fields[tag] = (fields[tag] or "") .. value
    index = value_end + 1
  end
  return fields
end

local CompanionFrame = {
  PS_START = 0x03,
  PS_NEXT = 0x04,
  PV_START = 0x05,
  PV_NEXT = 0x06,
  U_OPACK = 0x07,
  E_OPACK = 0x08,
}

function CompanionFrame.encode(frame_type, payload)
  assert(type(frame_type) == "number", "frame_type must be a number")
  assert(type(payload) == "string", "payload must be a string")
  return string.char(frame_type) .. Bytes.u24be(#payload) .. payload
end

-- Returns a message rather than raising, so the caller can drop the misframed
-- buffer first.
function CompanionFrame.oversized_frame_error(buffer, max_bytes, label)
  if #buffer < 4 then return nil end
  if not (max_bytes and max_bytes > 0) then return nil end
  local declared = 4 + Bytes.read_u24be(buffer, 2)
  if declared <= max_bytes then return nil end
  return tostring(label or "Companion") .. " frame declares " .. tostring(declared) ..
    " bytes, above the " .. tostring(max_bytes) .. " byte limit"
end

function CompanionFrame.name(frame_type)
  local names = {
    [CompanionFrame.PS_START] = "PS_START",
    [CompanionFrame.PS_NEXT] = "PS_NEXT",
    [CompanionFrame.PV_START] = "PV_START",
    [CompanionFrame.PV_NEXT] = "PV_NEXT",
    [CompanionFrame.U_OPACK] = "U_OPACK",
    [CompanionFrame.E_OPACK] = "E_OPACK",
  }
  return names[frame_type] or ("0x" .. string.format("%02x", tonumber(frame_type) or 0))
end

function CompanionFrame.try_decode(buffer)
  if #buffer < 4 then
    return nil, buffer
  end
  local frame_type = buffer:byte(1)
  local length = Bytes.read_u24be(buffer, 2)
  local frame_end = 4 + length
  if #buffer < frame_end then
    return nil, buffer
  end
  local payload = buffer:sub(5, frame_end)
  local rest = buffer:sub(frame_end + 1)
  return {
    frame_type = frame_type,
    length = length,
    payload = payload,
  }, rest
end

local OPACK = {}

function OPACK.bytes(data)
  assert(type(data) == "string", "OPACK bytes data must be a string")
  return {
    __opack_type = "bytes",
    data = data,
  }
end

function OPACK.dict(entries)
  assert(type(entries) == "table", "OPACK dict entries must be a table")
  return {
    __opack_type = "dict",
    entries = entries,
  }
end

function OPACK.array(elements)
  assert(type(elements) == "table", "OPACK array elements must be a table")
  return { __opack_type = "array", elements = elements }
end

function OPACK.int64(high32, low32)
  -- Two 32-bit halves: Lua's 53-bit mantissa cannot hold a 64-bit session SID.
  assert(type(high32) == "number" and high32 >= 0 and high32 <= 0xFFFFFFFF, "int64 high32 out of range")
  assert(type(low32) == "number" and low32 >= 0 and low32 <= 0xFFFFFFFF, "int64 low32 out of range")
  return { __opack_type = "int64", high32 = high32, low32 = low32 }
end

-- Always a float on the wire, as Apple expects for times even when they are whole.
function OPACK.double(value)
  assert(type(value) == "number" and value ~= 0 and math.abs(value) < math.huge, "unsupported OPACK double")
  return { __opack_type = "double", value = value }
end

local function encode_float64_le(value)
  local mantissa, exponent = math.abs(value), 0
  while mantissa >= 2 do mantissa, exponent = mantissa / 2, exponent + 1 end
  while mantissa < 1 do mantissa, exponent = mantissa * 2, exponent - 1 end
  local fraction = (mantissa - 1) * 2 ^ 52
  local high = (value < 0 and 0x80000000 or 0) + (exponent + 1023) * 0x100000 + math.floor(fraction / 2 ^ 32)
  return Bytes.uint_le(fraction % 2 ^ 32, 4) .. Bytes.uint_le(high, 4)
end

local function opack_ordered_entries(value)
  local keys = {}
  for key in pairs(value) do
    keys[#keys + 1] = key
  end
  table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)

  local entries = {}
  for _, key in ipairs(keys) do
    entries[#entries + 1] = { key, value[key] }
  end
  return entries
end

-- Minimal OPACK subset (pyatv's documentation):
--   0x01 true, 0x02 false, 0x07 -1, 0x08+n small int,
--   0x40+n short string, 0x70+n short bytes, 0xE0+n dict of n pairs.
-- Golden-vector tests must pass before expanding this.
-- Containers never take object-table slots: CoreUtils' decoder (and pyatv's
-- unpack) skips them, unlike pyatv's pack, whose later pointers then drift.
-- Private key on an object list for its lookup index; a linear scan per value
-- made large messages quadratic (seconds on the controller).
local _OPACK_INDEX = {}

local function opack_reuse_or_store(packed_bytes, object_list)
  if #packed_bytes <= 1 then
    return packed_bytes
  end

  local positions = object_list[_OPACK_INDEX]
  if not positions then
    positions = {}
    object_list[_OPACK_INDEX] = positions
  end
  local index = positions[packed_bytes]
  if index then
    local object_index = index - 1
    if object_index < 0x21 then
      return string.char(0xA0 + object_index)
    end
    if object_index <= 0xFF then
      return string.char(0xC1, object_index)
    end
    if object_index <= 0xFFFF then
      return string.char(0xC2, object_index % 0x100, math.floor(object_index / 0x100) % 0x100)
    end
    error("OPACK pointer index too large")
  end

  object_list[#object_list + 1] = packed_bytes
  positions[packed_bytes] = #object_list
  return packed_bytes
end

function OPACK._encode(value, object_list)
  local value_type = type(value)
  local packed_bytes

  if value_type == "table" and value.__opack_type == "bytes" then
    if #value.data <= 0x20 then
      packed_bytes = string.char(0x70 + #value.data) .. value.data
    elseif #value.data <= 0xFF then
      packed_bytes = string.char(0x91, #value.data) .. value.data
    elseif #value.data <= 0xFFFF then
      packed_bytes = string.char(0x92, #value.data % 0x100, math.floor(#value.data / 0x100) % 0x100) .. value.data
    elseif #value.data <= 0xFFFFFFFF then
      local out = { string.char(0x93) }
      for i = 0, 3 do
        out[#out + 1] = string.char(math.floor(#value.data / (0x100 ^ i)) % 0x100)
      end
      out[#out + 1] = value.data
      packed_bytes = table.concat(out)
    else
      error("OPACK byte string is too large")
    end
    return opack_reuse_or_store(packed_bytes, object_list)
  end

  if value_type == "table" and value.__opack_type == "dict" then
    assert(#value.entries <= 15, "only small OPACK dictionaries are implemented")
    local out = { string.char(0xE0 + #value.entries) }
    for _, entry in ipairs(value.entries) do
      out[#out + 1] = OPACK._encode(entry[1], object_list)
      out[#out + 1] = OPACK._encode(entry[2], object_list)
    end
    return table.concat(out)
  end

  if value_type == "table" and value.__opack_type == "array" then
    local n = #value.elements
    local out
    if n < 15 then
      out = { string.char(0xD0 + n) }
    else
      out = { string.char(0xDF) }
    end
    for _, elem in ipairs(value.elements) do
      out[#out + 1] = OPACK._encode(elem, object_list)
    end
    if n >= 15 then out[#out + 1] = string.char(0x03) end
    return table.concat(out)
  end

  if value_type == "table" and value.__opack_type == "int64" then
    packed_bytes = string.char(0x33)
      .. Bytes.uint_le(value.low32, 4)
      .. Bytes.uint_le(value.high32, 4)
    return opack_reuse_or_store(packed_bytes, object_list)
  end

  if value_type == "table" and value.__opack_type == "double" then
    return opack_reuse_or_store(string.char(0x36) .. encode_float64_le(value.value), object_list)
  end

  if value_type == "boolean" then
    return value and string.char(0x01) or string.char(0x02)
  end

  if value_type == "number" then
    assert(value >= 0 and value == math.floor(value), "unsupported OPACK integer")
    if value < 0x28 then
      return string.char(0x08 + value)
    end
    if value <= 0xFF then
      packed_bytes = string.char(0x30, value)
      return opack_reuse_or_store(packed_bytes, object_list)
    end
    if value <= 0xFFFF then
      packed_bytes = string.char(0x31, value % 0x100, math.floor(value / 0x100) % 0x100)
      return opack_reuse_or_store(packed_bytes, object_list)
    end
    if value <= 0xFFFFFFFF then
      local out = { string.char(0x32) }
      for i = 0, 3 do
        out[#out + 1] = string.char(math.floor(value / (0x100 ^ i)) % 0x100)
      end
      packed_bytes = table.concat(out)
      return opack_reuse_or_store(packed_bytes, object_list)
    end
    local out = { string.char(0x33) }
    for i = 0, 7 do
      out[#out + 1] = string.char(math.floor(value / (0x100 ^ i)) % 0x100)
    end
    packed_bytes = table.concat(out)
    return opack_reuse_or_store(packed_bytes, object_list)
  end

  if value_type == "string" then
    if #value <= 0x20 then
      packed_bytes = string.char(0x40 + #value) .. value
      return opack_reuse_or_store(packed_bytes, object_list)
    end
    if #value <= 0xFF then
      packed_bytes = string.char(0x61, #value) .. value
      return opack_reuse_or_store(packed_bytes, object_list)
    end
    if #value <= 0xFFFF then
      packed_bytes = string.char(0x62, #value % 0x100, math.floor(#value / 0x100) % 0x100) .. value
      return opack_reuse_or_store(packed_bytes, object_list)
    end
    error("OPACK string is too large")
  end

  if value_type == "table" then
    local entries = opack_ordered_entries(value)
    assert(#entries <= 15, "only small OPACK dictionaries are implemented")

    local out = { string.char(0xE0 + #entries) }
    for _, entry in ipairs(entries) do
      out[#out + 1] = OPACK._encode(entry[1], object_list)
      out[#out + 1] = OPACK._encode(entry[2], object_list)
    end
    return table.concat(out)
  end

  error("unsupported OPACK type: " .. value_type)
end

function OPACK.encode(value)
  return OPACK._encode(value, {})
end

local function decode_ieee754(sign, exponent, fraction, exponent_bits, fraction_bits, bias)
  local sign_multiplier = sign == 1 and -1 or 1
  local max_exponent = (2 ^ exponent_bits) - 1
  if exponent == max_exponent then
    if fraction == 0 then
      return sign_multiplier * math.huge
    end
    return 0 / 0
  end
  if exponent == 0 then
    if fraction == 0 then
      return sign_multiplier * 0
    end
    return sign_multiplier * (fraction / (2 ^ fraction_bits)) * (2 ^ (1 - bias))
  end
  return sign_multiplier * (1 + fraction / (2 ^ fraction_bits)) * (2 ^ (exponent - bias))
end

local function decode_float32_le(data, index)
  local b1, b2, b3, b4 = data:byte(index, index + 3)
  assert(b1 and b2 and b3 and b4, "truncated OPACK float32")
  local raw = b1 + b2 * 0x100 + b3 * 0x10000 + b4 * 0x1000000
  local sign = math.floor(raw / 0x80000000)
  local exponent = math.floor(raw / 0x800000) % 0x100
  local fraction = raw % 0x800000
  return decode_ieee754(sign, exponent, fraction, 8, 23, 127)
end

local function decode_float64_le(data, index)
  local b = { data:byte(index, index + 7) }
  assert(#b == 8, "truncated OPACK float64")
  local low32 = b[1] + b[2] * 0x100 + b[3] * 0x10000 + b[4] * 0x1000000
  local high32 = b[5] + b[6] * 0x100 + b[7] * 0x10000 + b[8] * 0x1000000
  local sign = math.floor(high32 / 0x80000000)
  local exponent = math.floor(high32 / 0x100000) % 0x800
  local high_fraction = high32 % 0x100000
  local fraction = high_fraction * 0x100000000 + low32
  return decode_ieee754(sign, exponent, fraction, 11, 52, 1023)
end

local function opack_values_equal(a, b)
  if type(a) ~= type(b) then return false end
  if type(a) ~= "table" then return a == b end
  if a.__opack_type == "bytes" and b.__opack_type == "bytes" then
    return a.data == b.data
  end
  return a == b
end

-- Same equality as opack_values_equal, via per-type lookups. Strings are
-- interned, so keying by the value itself costs nothing extra.
local function opack_store_unique(object_list, value)
  local seen = object_list[_OPACK_INDEX]
  if not seen then
    seen = { string = {}, number = {}, bytes = {} }
    object_list[_OPACK_INDEX] = seen
  end
  local kind, key = type(value), value
  local lookup
  if kind == "string" then
    lookup = seen.string
  elseif kind == "number" and value == value then  -- NaN never equals itself
    lookup = seen.number
  elseif kind == "table" and value.__opack_type == "bytes" then
    lookup, key = seen.bytes, value.data
  end
  if lookup then
    if lookup[key] then return end
    lookup[key] = true
  elseif kind ~= "number" then
    for _, existing in ipairs(object_list) do
      if opack_values_equal(existing, value) then return end
    end
  end
  object_list[#object_list + 1] = value
end

local function read_uint_le(data, index, length, what)
  local value = 0
  for i = 0, length - 1 do
    local byte = data:byte(index + i)
    assert(byte, "truncated OPACK " .. what)
    value = value + byte * (0x100 ^ i)
  end
  return value, index + length
end

local function read_slice(data, index, length, what)
  local value = data:sub(index, index + length - 1)
  assert(#value == length, "truncated OPACK " .. what)
  return value, index + length
end

local function opack_reference(object_list, object_index)
  local value = object_list[object_index + 1]
  assert(value ~= nil, "invalid OPACK object reference")
  return value
end

-- Calls read_entry until count entries are read, or for a count of 0x0F until
-- the 0x03 that ends an endless container.
local function read_entries(data, index, count, read_entry)
  if count == 0x0F then
    while data:byte(index) ~= 0x03 do index = read_entry(index) end
    return index + 1
  end
  for _ = 1, count do index = read_entry(index) end
  return index
end

local opack_decode_at

-- Chunks go through the shared object table so pointers after the collection
-- keep the same indexes as CoreUtils.
local function decode_endless_data(data, index, object_list)
  local chunks = {}
  while true do
    local marker = data:byte(index)
    assert(marker, "truncated OPACK endless data")
    if marker == 0x03 then return OPACK.bytes(table.concat(chunks)), index + 1 end
    local chunk
    chunk, index = opack_decode_at(data, index, object_list)
    assert(type(chunk) == "table" and chunk.__opack_type == "bytes",
      "OPACK endless data chunk must be bytes")
    chunks[#chunks + 1] = chunk.data
  end
end

local function decode_array(data, index, count, object_list)
  local result = {}
  index = read_entries(data, index, count, function(at)
    local value
    value, at = opack_decode_at(data, at, object_list)
    result[#result + 1] = value
    return at
  end)
  return result, index
end

local function decode_dictionary(data, index, count, object_list)
  local result = {}
  index = read_entries(data, index, count, function(at)
    local key, value
    key, at = opack_decode_at(data, at, object_list)
    value, at = opack_decode_at(data, at, object_list)
    result[key] = value
    return at
  end)
  return result, index
end

-- Values later references can point at. Returns nothing for any other marker.
local function decode_stored(data, index, marker, object_list)
  if marker == 0x05 then
    local value, after = read_slice(data, index, 16, "UUID")
    return Bytes.uuid(value), after
  end
  if marker == 0x06 then return read_uint_le(data, index, 8, "absolute time") end
  if marker == 0x35 then return decode_float32_le(data, index), index + 4 end
  if marker == 0x36 then return decode_float64_le(data, index), index + 8 end
  if marker >= 0x30 and marker <= 0x33 then
    return read_uint_le(data, index, 2 ^ (marker - 0x30), "integer")
  end
  if marker >= 0x40 and marker <= 0x64 then
    local length = marker - 0x40
    if marker > 0x60 then length, index = read_uint_le(data, index, marker - 0x60, "string length") end
    return read_slice(data, index, length, "string")
  end
  if marker >= 0x70 and marker <= 0x94 then
    local length = marker - 0x70
    if marker > 0x90 then length, index = read_uint_le(data, index, 2 ^ (marker - 0x91), "bytes length") end
    local value, after = read_slice(data, index, length, "bytes")
    return OPACK.bytes(value), after
  end
  if marker == 0x9F then return decode_endless_data(data, index, object_list) end
end

function opack_decode_at(data, index, object_list)
  local marker = data:byte(index)
  assert(marker, "truncated OPACK")
  index = index + 1

  if marker == 0x01 then return true, index end
  if marker == 0x02 then return false, index end
  if marker == 0x04 then return nil, index end
  if marker == 0x07 then return -1, index end
  if marker >= 0x08 and marker <= 0x2F then return marker - 0x08, index end
  if marker >= 0xA0 and marker <= 0xC0 then return opack_reference(object_list, marker - 0xA0), index end
  if marker >= 0xC1 and marker <= 0xC4 then
    local object_index, after = read_uint_le(data, index, marker - 0xC0, "object reference")
    return opack_reference(object_list, object_index), after
  end
  if marker >= 0xD0 and marker <= 0xDF then return decode_array(data, index, marker - 0xD0, object_list) end
  -- CoreUtils also emits the flagged 0xF0 family, with the count in the same nibble.
  if marker >= 0xE0 then return decode_dictionary(data, index, marker % 0x10, object_list) end

  local value, after = decode_stored(data, index, marker, object_list)
  if after == nil then error(string.format("unsupported OPACK marker 0x%02x", marker)) end
  opack_store_unique(object_list, value)
  return value, after
end

function OPACK.decode(data)
  local value, index = opack_decode_at(data, 1, {})
  assert(index == #data + 1, "trailing OPACK bytes")
  return value
end

return {
  TLV8 = TLV8,
  CompanionFrame = CompanionFrame,
  OPACK = OPACK,
  decode_float32_le = decode_float32_le,
  decode_float64_le = decode_float64_le,
}
