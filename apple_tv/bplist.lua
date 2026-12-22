-- Binary property lists, for AirPlay.

local Bytes = require("apple_tv.shared").Bytes

local BPlist = {}

function BPlist.bytes(data)
  assert(type(data) == "string", "bplist bytes value must be a string")
  return { __bplist_type = "bytes", data = data }
end

local function bplist_is_array(value)
  if type(value) ~= "table" then return false end
  local count = 0
  for key in pairs(value) do
    if type(key) ~= "number" or key < 1 or key ~= math.floor(key) then
      return false
    end
    count = count + 1
  end
  return count == #value
end

function BPlist.integer_object(value)
  assert(type(value) == "number" and value >= 0 and value == math.floor(value), "bplist integer must be unsigned")
  if value <= 0xFF then
    return string.char(0x10) .. Bytes.uint_be(value, 1)
  elseif value <= 0xFFFF then
    return string.char(0x11) .. Bytes.uint_be(value, 2)
  elseif value <= 0xFFFFFFFF then
    return string.char(0x12) .. Bytes.uint_be(value, 4)
  end
  return string.char(0x13) .. Bytes.uint_be(value, 8)
end

function BPlist.length_marker(prefix, length)
  if length < 15 then
    return string.char(prefix + length)
  end
  return string.char(prefix + 15) .. BPlist.integer_object(length)
end

function BPlist.encode(value)
  local objects = {}

  local function add(obj)
    objects[#objects + 1] = obj
    return #objects - 1
  end

  local function encode_object(obj)
    local value_type = type(obj)
    if value_type == "boolean" then
      return add(string.char(obj and 0x09 or 0x08))
    end
    if value_type == "number" then
      return add(BPlist.integer_object(obj))
    end
    if value_type == "string" then
      return add(BPlist.length_marker(0x50, #obj) .. obj)
    end
    if value_type == "table" then
      if obj.__bplist_type == "bytes" then
        return add(BPlist.length_marker(0x40, #(obj.data or "")) .. (obj.data or ""))
      end
      if bplist_is_array(obj) then
        local refs = {}
        for i = 1, #obj do
          refs[#refs + 1] = encode_object(obj[i])
        end
        local body = {}
        for _, ref in ipairs(refs) do
          body[#body + 1] = string.char(ref)
        end
        return add(BPlist.length_marker(0xA0, #refs) .. table.concat(body))
      end

      local keys = {}
      for key in pairs(obj) do
        assert(type(key) == "string", "bplist dictionary keys must be strings")
        keys[#keys + 1] = key
      end
      table.sort(keys)

      local key_refs = {}
      local value_refs = {}
      for _, key in ipairs(keys) do
        key_refs[#key_refs + 1] = encode_object(key)
        value_refs[#value_refs + 1] = encode_object(obj[key])
      end

      local body = {}
      for _, ref in ipairs(key_refs) do body[#body + 1] = string.char(ref) end
      for _, ref in ipairs(value_refs) do body[#body + 1] = string.char(ref) end
      return add(BPlist.length_marker(0xD0, #keys) .. table.concat(body))
    end
    error("unsupported bplist type: " .. tostring(value_type))
  end

  local top_object = encode_object(value)
  if #objects >= 256 then
    error("bplist encoder: " .. tostring(#objects) .. " objects exceeds 255-object limit (single-byte refs)")
  end

  local object_data = {}
  local offsets = {}
  local cursor = #"bplist00"
  for _, obj in ipairs(objects) do
    offsets[#offsets + 1] = cursor
    object_data[#object_data + 1] = obj
    cursor = cursor + #obj
  end

  local offset_int_size = cursor <= 0xFFFF and 2 or 4
  local offset_table = {}
  for _, offset in ipairs(offsets) do
    offset_table[#offset_table + 1] = Bytes.uint_be(offset, offset_int_size)
  end
  local offset_table_offset = cursor
  local trailer = string.rep("\0", 6) ..
    string.char(offset_int_size) ..
    string.char(1) ..
    Bytes.uint_be(#objects, 8) ..
    Bytes.uint_be(top_object, 8) ..
    Bytes.uint_be(offset_table_offset, 8)

  return "bplist00" .. table.concat(object_data) .. table.concat(offset_table) .. trailer
end

function BPlist.decode(data)
  assert(type(data) == "string" and data:sub(1, 8) == "bplist00", "not a binary plist")
  assert(#data >= 40, "truncated binary plist")

  local trailer = data:sub(#data - 31)
  local offset_int_size = trailer:byte(7)
  local object_ref_size = trailer:byte(8)
  local object_count = Bytes.read_uint_be(trailer, 9, 8)
  local top_object = Bytes.read_uint_be(trailer, 17, 8)
  local offset_table_offset = Bytes.read_uint_be(trailer, 25, 8)

  local offsets = {}
  for i = 0, object_count - 1 do
    offsets[i] = Bytes.read_uint_be(data, offset_table_offset + 1 + (i * offset_int_size), offset_int_size) + 1
  end

  local cache = {}
  local parse_object

  local function read_length(low, index)
    if low < 15 then
      return low, index
    end
    local marker = data:byte(index)
    assert(marker, "truncated bplist length")
    local kind = math.floor(marker / 0x10)
    local power = marker % 0x10
    assert(kind == 1, "extended bplist length must be integer")
    local size = 2 ^ power
    local value = Bytes.read_uint_be(data, index + 1, size)
    return value, index + 1 + size
  end

  local function read_ref(index)
    return Bytes.read_uint_be(data, index, object_ref_size), index + object_ref_size
  end

  parse_object = function(ref)
    if cache[ref] ~= nil then
      return cache[ref]
    end

    local index = offsets[ref]
    assert(index, "invalid bplist object reference")
    local marker = data:byte(index)
    assert(marker, "truncated bplist object")
    local kind = math.floor(marker / 0x10)
    local low = marker % 0x10
    index = index + 1

    local value
    if kind == 0 then
      if low == 0x8 then value = false
      elseif low == 0x9 then value = true
      else value = nil end
    elseif kind == 1 then
      value = Bytes.read_uint_be(data, index, 2 ^ low)
    elseif kind == 4 then
      local length
      length, index = read_length(low, index)
      value = BPlist.bytes(data:sub(index, index + length - 1))
    elseif kind == 5 then
      local length
      length, index = read_length(low, index)
      value = data:sub(index, index + length - 1)
    elseif kind == 6 then
      local length
      length, index = read_length(low, index)
      local chars = {}
      for i = 0, length - 1 do
        local code = Bytes.read_uint_be(data, index + (i * 2), 2)
        chars[#chars + 1] = code < 128 and string.char(code) or "?"
      end
      value = table.concat(chars)
    elseif kind == 0xA then
      local length
      length, index = read_length(low, index)
      value = {}
      cache[ref] = value
      for i = 1, length do
        local child_ref
        child_ref, index = read_ref(index)
        value[i] = parse_object(child_ref)
      end
      return value
    elseif kind == 0xD then
      local length
      length, index = read_length(low, index)
      local key_refs = {}
      local value_refs = {}
      for i = 1, length do
        key_refs[i], index = read_ref(index)
      end
      for i = 1, length do
        value_refs[i], index = read_ref(index)
      end
      value = {}
      cache[ref] = value
      for i = 1, length do
        value[tostring(parse_object(key_refs[i]))] = parse_object(value_refs[i])
      end
      return value
    else
      error("unsupported bplist marker 0x" .. string.format("%02x", marker))
    end

    cache[ref] = value
    return value
  end

  return parse_object(top_object)
end

function BPlist.describe(value, depth)
  depth = depth or 0
  if depth > 3 then return "..." end
  local value_type = type(value)
  if value_type == "nil" then return "nil" end
  if value_type == "boolean" or value_type == "number" then return tostring(value) end
  if value_type == "string" then
    local printable = value:gsub("[^%g ]", ".")
    if #printable > 80 then printable = printable:sub(1, 80) .. "..." end
    return '"' .. printable .. '"'
  end
  if value_type == "table" then
    if value.__bplist_type == "bytes" then
      return "bytes(" .. tostring(#(value.data or "")) .. ")=" .. Bytes.hex((value.data or ""):sub(1, 24))
    end
    local parts = {}
    if bplist_is_array(value) then
      for i = 1, math.min(#value, 8) do
        parts[#parts + 1] = BPlist.describe(value[i], depth + 1)
      end
      if #value > 8 then parts[#parts + 1] = "..." end
      return "[" .. table.concat(parts, ", ") .. "]"
    end
    local keys = {}
    for key in pairs(value) do keys[#keys + 1] = tostring(key) end
    table.sort(keys)
    for i = 1, math.min(#keys, 8) do
      local key = keys[i]
      parts[#parts + 1] = key .. "=" .. BPlist.describe(value[key], depth + 1)
    end
    if #keys > 8 then parts[#parts + 1] = "..." end
    return "{" .. table.concat(parts, ", ") .. "}"
  end
  return tostring(value)
end

return {
  BPlist = BPlist,
}
