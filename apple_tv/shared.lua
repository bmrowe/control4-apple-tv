-- What every module uses: the C4 stub for tests, logging and byte helpers. C4Driver
-- is created here and filled in by the modules, so they can call each other.

-- Sentinel stub so DCP libraries can be required outside Control4. has_c4()
-- compares identity against it, so a test may swap in a fake C4 and be real.
local _C4_STUB
if C4 == nil then
  _C4_STUB = {
    GetDriverConfigInfo = function() return "Apple TV Companion" end,
    GetDeviceID = function() return 0 end,
  }
  C4 = _C4_STUB
end

require('drivers-common-public.global.lib')
require('drivers-common-public.global.timer')
require('drivers-common-public.global.handlers')

local Driver = {}
local C4Driver = {}

function Driver.version()
  local ok, version = pcall(C4.GetDriverConfigInfo, C4, "version")
  if ok and version ~= nil and tostring(version) ~= "" then return tostring(version) end
  return "unknown"
end

local function has_c4()
  return C4 ~= nil and C4 ~= _C4_STUB
end

local function clock_ms()
  if has_c4() and C4.GetTime then
    local ok, value = pcall(C4.GetTime, C4)
    if ok and type(value) == "number" then
      return value
    end
  end
  return (os.time() or 0) * 1000
end

local Log = {}

-- Arguments are evaluated before the call, so Log.debug's early-out cannot save
-- building the message. Guard per-frame call sites and payload formatting.
function Log.is_debug()
  if not has_c4() then
    return true
  end
  return DEBUGPRINT and true or false
end

function Log.debug(message)
  if not Log.is_debug() then
    return
  end
  local line = "[AppleTV] [DEBUG] " .. tostring(message)
  if has_c4() and C4.DebugLog then
    print(line)
    C4:DebugLog(line)
  else
    print(line)
  end
end

function Log.error(message)
  local line = "[AppleTV] [ERROR] " .. tostring(message)
  if has_c4() and C4.ErrorLog then
    print(line)
    C4:ErrorLog(line)
  else
    io.stderr:write(line .. "\n")
  end
end

function Log.output(message)
  local line = "[AppleTV] " .. tostring(message)
  print(line)
  if has_c4() and C4.DebugLog then
    C4:DebugLog(line)
  end
end

-- Refusal is normal for a sleeping Apple TV, so report once per episode. The
-- counter lives on `owner`, which outlives the per-session state.
local Refused = {}
Refused.ECONNREFUSED = "111"

function Refused.matches(err_code)
  return tostring(err_code) == Refused.ECONNREFUSED
end

function Refused.note_error(owner, label, err_code, err_msg)
  local message = tostring(label) .. " TCP error: code=" .. tostring(err_code) ..
    " message=" .. tostring(err_msg)
  if not Refused.matches(err_code) then
    owner.refused_attempts = 0
    Log.error(message)
    return
  end
  owner.refused_attempts = (owner.refused_attempts or 0) + 1
  if owner.refused_attempts == 1 then
    Log.error(message .. " (expected while the Apple TV is asleep; further " ..
      "refusals log at debug until it accepts a connection)")
  else
    Log.debug(message .. " attempt=" .. tostring(owner.refused_attempts))
  end
end

function Refused.note_connected(owner, label)
  local attempts = owner.refused_attempts or 0
  owner.refused_attempts = 0
  if attempts == 0 then return end
  Log.output(tostring(label) .. " TCP connection accepted after " ..
    tostring(attempts) .. " refused attempt(s)")
end

local Bytes = {}

function Bytes.byte(value)
  assert(value >= 0 and value <= 255, "byte out of range")
  return string.char(value)
end

function Bytes.u24be(value)
  assert(value >= 0 and value <= 0xFFFFFF, "u24 out of range")
  local b1 = math.floor(value / 0x10000) % 0x100
  local b2 = math.floor(value / 0x100) % 0x100
  local b3 = value % 0x100
  return string.char(b1, b2, b3)
end

function Bytes.read_u24be(data, offset)
  offset = offset or 1
  local b1, b2, b3 = data:byte(offset, offset + 2)
  assert(b1 and b2 and b3, "not enough bytes for u24")
  return b1 * 0x10000 + b2 * 0x100 + b3
end

function Bytes.hex(data)
  return (data:gsub(".", function(ch)
    return string.format("%02x", ch:byte())
  end))
end

function Bytes.uuid(data)
  return (Bytes.hex(data):gsub("^(%x%x%x%x%x%x%x%x)(%x%x%x%x)(%x%x%x%x)(%x%x%x%x)", "%1-%2-%3-%4-"))
end

function Bytes.from_hex(hex)
  hex = hex:gsub("%s+", "")
  assert(#hex % 2 == 0, "hex string must have even length")
  return (hex:gsub("..", function(pair)
    return string.char(tonumber(pair, 16))
  end))
end

function Bytes.uint_le(value, length)
  assert(value >= 0 and value == math.floor(value), "integer required")
  local out = {}
  for i = 1, length do
    out[i] = string.char(value % 0x100)
    value = math.floor(value / 0x100)
  end
  return table.concat(out)
end

function Bytes.read_u16le(data, offset)
  offset = offset or 1
  local b1, b2 = data:byte(offset, offset + 1)
  assert(b1 and b2, "not enough bytes for u16le")
  return b1 + b2 * 0x100
end

function Bytes.read_uint_le(data, offset, length)
  offset = offset or 1
  length = length or (#data - offset + 1)
  local value = 0
  for i = length - 1, 0, -1 do
    local b = data:byte(offset + i)
    assert(b, "not enough bytes for little-endian uint")
    value = value * 0x100 + b
  end
  return value
end

function Bytes.read_uint_be(data, offset, length)
  offset = offset or 1
  local value = 0
  for i = 0, length - 1 do
    local b = data:byte(offset + i)
    assert(b, "not enough bytes for uint")
    value = value * 0x100 + b
  end
  return value
end

function Bytes.uint_be(value, length)
  assert(value >= 0 and value == math.floor(value), "integer required")
  local out = {}
  for i = length - 1, 0, -1 do
    out[#out + 1] = string.char(math.floor(value / (0x100 ^ i)) % 0x100)
  end
  return table.concat(out)
end

return {
  Driver = Driver,
  C4Driver = C4Driver,
  has_c4 = has_c4,
  clock_ms = clock_ms,
  Log = Log,
  Refused = Refused,
  Bytes = Bytes,
}
