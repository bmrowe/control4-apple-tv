-- Self-contained Control4 Apple TV driver scaffold.
-- The goal is to keep the Companion protocol core testable outside Control4.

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

function Bytes.from_hex(hex)
  hex = hex:gsub("%s+", "")
  assert(#hex % 2 == 0, "hex string must have even length")
  return (hex:gsub("..", function(pair)
    return string.char(tonumber(pair, 16))
  end))
end

local MDNS = {}
MDNS.SERVICE = "_companion-link._tcp.local"
MDNS.AIRPLAY_SERVICE = "_airplay._tcp.local"
MDNS.PORT = 5353
MDNS.DEFAULT_COMPANION_PORT = 49153
MDNS.binding = nil
MDNS.host = nil
MDNS.pending_callback = nil
MDNS.pending_fallback_port = nil
MDNS.pending_label = nil
MDNS.pending_cache_companion_port = false
MDNS.pending_info_callback = false
MDNS.timeout_timer = nil
MDNS.last_port_by_host = {}
MDNS.TIMEOUT_MS = 1500
MDNS.QUEUE_MAX = 8
MDNS.queue = {}
MDNS.in_flight = false
MDNS.started_at_ms = nil

MDNS.now_ms = clock_ms

local function dns_encode_name(name)
  local out = {}
  for label in tostring(name):gmatch("[^%.]+") do
    assert(#label <= 63, "DNS label too long")
    out[#out + 1] = string.char(#label)
    out[#out + 1] = label
  end
  out[#out + 1] = "\0"
  return table.concat(out)
end

local function dns_read_u16(data, index)
  local b1, b2 = data:byte(index, index + 1)
  assert(b1 and b2, "truncated DNS u16")
  return b1 * 0x100 + b2, index + 2
end

local function dns_read_u32(data, index)
  local high, next_index = dns_read_u16(data, index)
  local low
  low, next_index = dns_read_u16(data, next_index)
  return high * 0x10000 + low, next_index
end

local function dns_read_name(data, index, depth)
  depth = depth or 0
  assert(depth < 16, "DNS name compression loop")
  local labels = {}
  local jumped = false
  local original_next = nil

  while true do
    local length = data:byte(index)
    assert(length, "truncated DNS name")

    if length == 0 then
      index = index + 1
      break
    end

    local prefix = math.floor(length / 0x40)
    if prefix == 3 then
      local b2 = data:byte(index + 1)
      assert(b2, "truncated DNS compression pointer")
      local pointer = ((length % 0x40) * 0x100) + b2 + 1
      if not jumped then original_next = index + 2 end
      local pointed_name = dns_read_name(data, pointer, depth + 1)
      if pointed_name ~= "" then labels[#labels + 1] = pointed_name end
      jumped = true
      index = original_next
      break
    end

    assert(prefix == 0, "unsupported DNS label type")
    local label = data:sub(index + 1, index + length)
    assert(#label == length, "truncated DNS label")
    labels[#labels + 1] = label
    index = index + length + 1
  end

  return table.concat(labels, "."), index
end

function MDNS.build_query(service_name)
  local id = 0
  local flags = 0
  local qdcount = 1
  local header = string.char(
    math.floor(id / 0x100), id % 0x100,
    math.floor(flags / 0x100), flags % 0x100,
    0, qdcount,
    0, 0,
    0, 0,
    0, 0
  )
  -- PTR query, QU class bit set so the Apple TV can reply directly to us.
  return header .. dns_encode_name(service_name) .. string.char(0, 12, 0x80, 1)
end

function MDNS.parse_service_port(data, service_name)
  local info = MDNS.parse_service_info(data, service_name)
  return info and info.port or nil
end

function MDNS.parse_txt_rdata(data, rdata_start, rdata_end)
  local txt = {}
  local index = rdata_start
  while index <= rdata_end do
    local length = data:byte(index)
    if not length then break end
    index = index + 1
    local item = data:sub(index, index + length - 1)
    index = index + length
    local key, value = item:match("^([^=]+)=(.*)$")
    if key then
      txt[key] = value
      txt[key:lower()] = value
    elseif item ~= "" then
      txt[item] = true
      txt[item:lower()] = true
    end
  end
  return txt
end

function MDNS.parse_service_info(data, service_name)
  if type(data) ~= "string" or #data < 12 then return nil end
  service_name = service_name or MDNS.SERVICE
  local qdcount = data:byte(5) * 0x100 + data:byte(6)
  local ancount = data:byte(7) * 0x100 + data:byte(8)
  local nscount = data:byte(9) * 0x100 + data:byte(10)
  local arcount = data:byte(11) * 0x100 + data:byte(12)
  local index = 13
  local service_names = {
    [service_name] = true,
    [service_name .. "."] = true,
  }

  local parse_ok, info = pcall(function()
    local result = { port = nil, txt = {}, instance = nil, service = service_name }
    for _ = 1, qdcount do
      local _
      _, index = dns_read_name(data, index)
      index = index + 4
    end
    for _ = 1, ancount + nscount + arcount do
      local name
      name, index = dns_read_name(data, index)
      local rr_type; rr_type, index = dns_read_u16(data, index)
      local _rr_class; _rr_class, index = dns_read_u16(data, index)
      local _ttl; _ttl, index = dns_read_u32(data, index)
      local rdlength; rdlength, index = dns_read_u16(data, index)
      local rdata_start = index
      local rdata_end = rdata_start + rdlength - 1
      assert(rdata_end <= #data, "truncated DNS rdata")
      if rr_type == 12 and (name == service_name or name == service_name .. ".") then
        local ptr_name = dns_read_name(data, rdata_start)
        service_names[ptr_name] = true
        result.instance = result.instance or ptr_name
      elseif rr_type == 33 and service_names[name] then
        local _priority, i = dns_read_u16(data, rdata_start)
        local _weight; _weight, i = dns_read_u16(data, i)
        local srv_port; srv_port = dns_read_u16(data, i)
        if srv_port and srv_port > 0 then result.port = srv_port end
      elseif rr_type == 16 and service_names[name] then
        result.txt = MDNS.parse_txt_rdata(data, rdata_start, rdata_end)
      end
      index = rdata_end + 1
    end
    if result.port or next(result.txt) ~= nil then
      return result
    end
    return nil
  end)
  return parse_ok and info or nil
end

function MDNS.parse_companion_port(data)
  return MDNS.parse_service_port(data, MDNS.SERVICE)
end

function MDNS.cached_port(host)
  return MDNS.last_port_by_host[host] or MDNS.DEFAULT_COMPANION_PORT
end

function MDNS.has_cached_port(host)
  return host ~= nil and MDNS.last_port_by_host[host] ~= nil
end

function MDNS.invalidate(host)
  if host then
    MDNS.last_port_by_host[host] = nil
  end
end

function MDNS.allocate_binding()
  if MDNS.binding then return MDNS.binding end
  local binding = 6889
  if has_c4() and C4.GetBindingAddress then
    while binding >= 6850 do
      local address = C4:GetBindingAddress(binding)
      if address == nil or address == "" then
        MDNS.binding = binding
        return binding
      end
      binding = binding - 1
    end
  end
  MDNS.binding = 6889
  return MDNS.binding
end

function MDNS.close()
  if MDNS.timeout_timer then
    if type(CancelTimer) == "function" then pcall(CancelTimer, MDNS.timeout_timer) end
    MDNS.timeout_timer = nil
  end
  if has_c4() and MDNS.binding then
    pcall(function() C4:NetDisconnect(MDNS.binding, MDNS.PORT, "UDP") end)
    if RFN then RFN[MDNS.binding] = nil end
    if OCS then OCS[MDNS.binding] = nil end
    if C4.SetBindingAddress then pcall(function() C4:SetBindingAddress(MDNS.binding, "") end) end
  end
  MDNS.pending_callback = nil
  MDNS.pending_fallback_port = nil
  MDNS.pending_label = nil
  MDNS.pending_cache_companion_port = false
  MDNS.pending_info_callback = false
  MDNS.host = nil
  MDNS.in_flight = false
  MDNS.started_at_ms = nil
end

-- Teardown only: queued callers are dropped unanswered, which is safe because
-- nobody is left to care about the answer.
function MDNS.cancel_all()
  MDNS.queue = {}
  MDNS.close()
end

function MDNS._start_next()
  if MDNS.in_flight then
    return
  end
  local request = table.remove(MDNS.queue, 1)
  if request then
    Log.debug(tostring(request.label or "mDNS") .. " discovery dequeued")
    MDNS._begin(request)
  end
end

function MDNS.finish(info_or_port, source)
  local callback = MDNS.pending_callback
  local host = MDNS.host
  local fallback_port = MDNS.pending_fallback_port
  local label = MDNS.pending_label or "mDNS"
  local cache_companion_port = MDNS.pending_cache_companion_port
  local info_callback = MDNS.pending_info_callback
  local info = type(info_or_port) == "table" and info_or_port or { port = info_or_port }
  local port = info.port
  if port and host and cache_companion_port then
    MDNS.last_port_by_host[host] = port
  end
  if port then
    Log.debug(tostring(label) .. " discovered port=" .. tostring(port) ..
      " source=" .. tostring(source or "response"))
  end
  MDNS.close()
  if callback then
    if info_callback then
      if port or (info.txt and next(info.txt) ~= nil) then
        callback(info)
      else
        callback(nil)
      end
    else
      callback(port or fallback_port)
    end
  end
  -- The callback may have started its own discovery; _start_next respects that.
  MDNS._start_next()
end

function MDNS._begin(request)
  MDNS.close()
  RFN = RFN or {}
  OCS = OCS or {}
  local binding = MDNS.allocate_binding()
  local host, service_name, label = request.host, request.service_name, request.label
  MDNS.in_flight = true
  MDNS.started_at_ms = MDNS.now_ms()
  MDNS.host = host
  MDNS.pending_callback = request.callback
  MDNS.pending_fallback_port = request.fallback_port
  MDNS.pending_label = label
  MDNS.pending_cache_companion_port = service_name == MDNS.SERVICE
  MDNS.pending_info_callback = true

  RFN[binding] = function(_, _, data)
    local info = MDNS.parse_service_info(data, service_name)
    if info and (info.port or (info.txt and next(info.txt) ~= nil)) then
      MDNS.finish(info, "mdns")
    end
  end

  OCS[binding] = function(_, _, status)
    if status == "ONLINE" then
      Log.debug(tostring(label or "mDNS") .. " query requested: host=" .. tostring(host) ..
        " service=" .. tostring(service_name))
      C4:SendToNetwork(binding, MDNS.PORT, MDNS.build_query(service_name))
    end
  end

  Log.debug(tostring(label or "mDNS") .. " discovery starting: host=" .. tostring(host))
  C4:CreateNetworkConnection(binding, host)
  C4:NetConnect(binding, MDNS.PORT, "UDP")

  if type(SetTimer) == "function" then
    MDNS.timeout_timer = "AppleTV_mdns_timeout"
    SetTimer(MDNS.timeout_timer, MDNS.TIMEOUT_MS, function()
      Log.debug(tostring(label or "mDNS") .. " discovery timed out")
      MDNS.finish(nil, "timeout")
    end)
  end
end

-- Single-flight: one binding, one pending callback. Companion and AirPlay
-- discovery used to clobber each other, the second closing the first's socket
-- and stranding its caller forever. Queue instead of stealing.
function MDNS.discover_service_info(host, service_name, fallback_port, label, callback)
  if not host or host == "" then
    callback(fallback_port and { port = fallback_port } or nil)
    return
  end

  if not (has_c4() and C4.CreateNetworkConnection and C4.NetConnect and C4.SendToNetwork) then
    callback(fallback_port and { port = fallback_port } or nil)
    return
  end

  local request = {
    host = host,
    service_name = service_name,
    fallback_port = fallback_port,
    label = label,
    callback = callback,
  }

  -- Clobbering used to double as self-healing: a discovery whose timer never
  -- fired got cleared by the next one. Keep that safety net explicitly.
  if MDNS.in_flight then
    local age = MDNS.now_ms() - (MDNS.started_at_ms or 0)
    if age > MDNS.TIMEOUT_MS * 4 then
      Log.error("mDNS discovery stalled for " .. tostring(age) .. "ms; forcing completion")
      MDNS.finish(nil, "stalled")
    end
  end

  if MDNS.in_flight then
    if #MDNS.queue >= MDNS.QUEUE_MAX then
      local dropped = table.remove(MDNS.queue, 1)
      Log.error("mDNS queue full; dropping oldest queued discovery: " ..
        tostring(dropped and dropped.label))
      if dropped and dropped.callback then
        dropped.callback(nil)
      end
    end
    MDNS.queue[#MDNS.queue + 1] = request
    Log.debug(tostring(label or "mDNS") .. " discovery queued behind " ..
      tostring(MDNS.pending_label or "in-flight discovery"))
    return
  end

  MDNS._begin(request)
end

function MDNS.discover_service_port(host, service_name, fallback_port, label, callback)
  return MDNS.discover_service_info(host, service_name, fallback_port, label, function(info)
    callback((info and info.port) or fallback_port)
  end)
end

function MDNS.discover_companion_port(host, callback)
  return MDNS.discover_service_port(host, MDNS.SERVICE, MDNS.cached_port(host), "Companion mDNS", callback)
end

function MDNS.discover_airplay_info(host, callback)
  return MDNS.discover_service_info(host, MDNS.AIRPLAY_SERVICE, nil, "AirPlay mDNS", callback)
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

local function opack_decode_at(data, index, object_list)
  object_list = object_list or {}
  local marker = data:byte(index)
  assert(marker, "truncated OPACK")

  if marker == 0x01 then
    return true, index + 1
  end
  if marker == 0x02 then
    return false, index + 1
  end
  if marker == 0x04 then
    return nil, index + 1
  end
  if marker == 0x05 then
    local value = data:sub(index + 1, index + 16)
    assert(#value == 16, "truncated OPACK UUID")
    local hex = Bytes.hex(value)
    local uuid = hex:sub(1, 8) .. "-" ..
      hex:sub(9, 12) .. "-" ..
      hex:sub(13, 16) .. "-" ..
      hex:sub(17, 20) .. "-" ..
      hex:sub(21, 32)
    opack_store_unique(object_list, uuid)
    return uuid, index + 17
  end
  if marker == 0x06 then
    local value = 0
    for i = 0, 7 do
      local byte = data:byte(index + 1 + i)
      assert(byte, "truncated OPACK absolute time")
      value = value + byte * (0x100 ^ i)
    end
    opack_store_unique(object_list, value)
    return value, index + 9
  end
  if marker == 0x07 then
    return -1, index + 1
  end
  if marker >= 0x08 and marker <= 0x2F then
    return marker - 0x08, index + 1
  end
  if marker == 0x35 then
    local value = decode_float32_le(data, index + 1)
    opack_store_unique(object_list, value)
    return value, index + 5
  end
  if marker == 0x36 then
    local value = decode_float64_le(data, index + 1)
    opack_store_unique(object_list, value)
    return value, index + 9
  end
  if marker >= 0x30 and marker <= 0x33 then
    local length = 2 ^ (marker - 0x30)
    local value = 0
    for i = 0, length - 1 do
      local byte = data:byte(index + 1 + i)
      assert(byte, "truncated OPACK integer")
      value = value + byte * (0x100 ^ i)
    end
    opack_store_unique(object_list, value)
    return value, index + 1 + length
  end
  if marker >= 0x40 and marker <= 0x60 then
    local length = marker - 0x40
    local value = data:sub(index + 1, index + length)
    assert(#value == length, "truncated OPACK string")
    opack_store_unique(object_list, value)
    return value, index + 1 + length
  end
  if marker > 0x60 and marker <= 0x64 then
    local length_bytes = marker - 0x60
    local length = 0
    for i = 0, length_bytes - 1 do
      local byte = data:byte(index + 1 + i)
      assert(byte, "truncated OPACK string length")
      length = length + byte * (0x100 ^ i)
    end
    local value_start = index + 1 + length_bytes
    local value = data:sub(value_start, value_start + length - 1)
    assert(#value == length, "truncated OPACK string")
    opack_store_unique(object_list, value)
    return value, value_start + length
  end
  if marker >= 0x70 and marker <= 0x90 then
    local length = marker - 0x70
    local value = data:sub(index + 1, index + length)
    assert(#value == length, "truncated OPACK bytes")
    local wrapped = OPACK.bytes(value)
    opack_store_unique(object_list, wrapped)
    return wrapped, index + 1 + length
  end
  if marker >= 0x91 and marker <= 0x94 then
    local length_bytes = 2 ^ (marker - 0x91)
    local length = 0
    for i = 0, length_bytes - 1 do
      local byte = data:byte(index + 1 + i)
      assert(byte, "truncated OPACK bytes length")
      length = length + byte * (0x100 ^ i)
    end
    local value_start = index + 1 + length_bytes
    local value = data:sub(value_start, value_start + length - 1)
    assert(#value == length, "truncated OPACK bytes")
    local wrapped = OPACK.bytes(value)
    opack_store_unique(object_list, wrapped)
    return wrapped, value_start + length
  end
  if marker == 0x9F then
    -- Indefinite raw data is encoded as ordinary OPACK byte-string chunks and
    -- terminated by 0x03. Decode each chunk through the shared object table so
    -- pointers after the collection retain the same indexes as CoreUtils.
    local chunks = {}
    index = index + 1
    while true do
      local next_marker = data:byte(index)
      assert(next_marker, "truncated OPACK endless data")
      if next_marker == 0x03 then
        index = index + 1
        break
      end
      local chunk
      chunk, index = opack_decode_at(data, index, object_list)
      assert(type(chunk) == "table" and chunk.__opack_type == "bytes",
        "OPACK endless data chunk must be bytes")
      chunks[#chunks + 1] = chunk.data
    end
    local wrapped = OPACK.bytes(table.concat(chunks))
    opack_store_unique(object_list, wrapped)
    return wrapped, index
  end
  if marker >= 0xD0 and marker <= 0xDF then
    local count = marker - 0xD0
    local result = {}
    index = index + 1
    if count == 0x0F then  -- endless array terminated by 0x03
      while data:byte(index) ~= 0x03 do
        local elem
        elem, index = opack_decode_at(data, index, object_list)
        result[#result + 1] = elem
      end
      index = index + 1
    else
      for _ = 1, count do
        local elem
        elem, index = opack_decode_at(data, index, object_list)
        result[#result + 1] = elem
      end
    end
    return result, index
  end

  if marker >= 0xE0 then
    -- CoreUtils also emits the flagged 0xF0 family. Its low nibble carries the
    -- same entry count as 0xE0 (for example 0xF2 is a two-entry container).
    local count = marker % 0x10
    local result = {}
    index = index + 1
    if count == 0x0F then  -- endless dictionary terminated by 0x03
      while data:byte(index) ~= 0x03 do
        local key
        key, index = opack_decode_at(data, index, object_list)
        local value
        value, index = opack_decode_at(data, index, object_list)
        result[key] = value
      end
      index = index + 1
    else
      for _ = 1, count do
        local key
        key, index = opack_decode_at(data, index, object_list)
        local value
        value, index = opack_decode_at(data, index, object_list)
        result[key] = value
      end
    end
    return result, index
  end

  if marker >= 0xA0 and marker <= 0xC0 then
    local object_index = marker - 0xA0 + 1
    local value = object_list[object_index]
    assert(value ~= nil, "invalid OPACK object reference")
    return value, index + 1
  end

  if marker >= 0xC1 and marker <= 0xC4 then
    local length_bytes = marker - 0xC0
    local object_index = 0
    for i = 0, length_bytes - 1 do
      local byte = data:byte(index + 1 + i)
      assert(byte, "truncated OPACK object reference")
      object_index = object_index + byte * (0x100 ^ i)
    end
    local value = object_list[object_index + 1]
    assert(value ~= nil, "invalid OPACK object reference")
    return value, index + 1 + length_bytes
  end

  error(string.format("unsupported OPACK marker 0x%02x", marker))
end

function OPACK.decode(data)
  local value, index = opack_decode_at(data, 1, {})
  assert(index == #data + 1, "trailing OPACK bytes")
  return value
end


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

local function _hexbytes(h)
  return (h:gsub("..", function(cc) return string.char(tonumber(cc, 16)) end))
end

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
  if _P then return end
  local ok, ossl = pcall(require, "openssl")
  assert(ok and ossl and ossl.bn, "openssl.bn is required for X25519/Ed25519 arithmetic")
  _bn = ossl.bn
  _P = _bn.text(_hexbytes("7f" .. ("ff"):rep(30) .. "ed"))
  _L = _bn.text(_hexbytes("10" .. ("00"):rep(15) .. "14def9dea2f79cd65812631a5cf5d3ed"))
  _F0 = _bn.number(0)
  _F1 = _bn.number(1)
  _A24 = _bn.number(121665)
  _D = fmul(fsub(_F0, _bn.number(121665)), finv(_bn.number(121666)))
  _D2 = fadd(_D, _D)
  local by = fmul(_bn.number(4), finv(_bn.number(5)))
  local bx = _recover_x(by, 0)
  _B = { X = bx, Y = by, Z = _F1, T = fmul(bx, by) }
  _IDENT = { X = _F0, Y = _F1, Z = _F1, T = _F0 }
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

function Ed25519Pure.sign(private_key, public_key, message)
  _ensure_curve()
  local h = _sha512_bytes(private_key)
  local a_le = _clamp(h:sub(1, 32))
  local a = le_to_bn(a_le)
  local prefix = h:sub(33, 64)
  local r = _hash_scalar(_sha512_bytes(prefix .. message))
  local R = _encode_point(_scalar_mult(_B, bn_to_le(r, 32)))
  local k = _hash_scalar(_sha512_bytes(R .. public_key .. message))
  local S = _bn.addmod(r, _bn.mulmod(k, a, _L), _L)
  return R .. bn_to_le(S, 32)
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

local Storage = {}
Storage.KEY = "apple_tv_companion_state"

function Storage.load()
  if has_c4() then
    return PersistGetValue(Storage.KEY, true) or {}
  end
  return Driver._test_storage or {}
end

function Storage.save(state)
  if has_c4() then
    PersistSetValue(Storage.KEY, state, true)
  else
    Driver._test_storage = state
  end
end

local Credentials = {}

function Credentials.parse(detail_string)
  if detail_string == nil or detail_string == "" then
    return {
      ltpk = "",
      ltsk = "",
      atv_id = "",
      client_id = "",
      type = "Null",
    }
  end

  local parts = {}
  for part in string.gmatch(detail_string, "([^:]+)") do
    parts[#parts + 1] = part
  end

  assert(#parts == 4, "credentials must be HAP credentials: ltpk:ltsk:atv_id:client_id")

  local credentials = {
    ltpk = Bytes.from_hex(parts[1]),
    ltsk = Bytes.from_hex(parts[2]),
    atv_id = Bytes.from_hex(parts[3]),
    client_id = Bytes.from_hex(parts[4]),
  }

  assert(credentials.ltpk ~= "" and credentials.ltsk ~= "" and credentials.atv_id ~= "" and credentials.client_id ~= "", "invalid HAP credentials")
  credentials.type = "HAP"
  return credentials
end

function Credentials.stringify(credentials)
  assert(type(credentials) == "table", "credentials must be a table")
  return table.concat({
    Bytes.hex(credentials.ltpk or ""),
    Bytes.hex(credentials.ltsk or ""),
    Bytes.hex(credentials.atv_id or ""),
    Bytes.hex(credentials.client_id or ""),
  }, ":")
end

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

function Crypto.pair_verify_response(credentials, private_key, public_key, server_public_key, encrypted_data)
  return crypto_method(Crypto, "pair_verify_response")(credentials, private_key, public_key, server_public_key, encrypted_data)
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
  _ensure_curve()
  local function clamp(k)
    local b = { k:byte(1, 32) }
    b[1] = b[1] - b[1] % 8
    b[32] = b[32] % 64 + 64
    for i = 1, 32 do b[i] = string.char(b[i]) end
    return table.concat(b)
  end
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
      local key = read(seq(int("\1"), der(0x04, clamp(k):reverse()), der(0xa0, params),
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
    public_key = Ed25519Pure.public_key_from_private(private_key),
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
  assert(identifier == credentials.atv_id, "incorrect Apple TV Pair-Verify identifier")
  assert(signature, "Apple TV Pair-Verify signature missing")

  local device_info = server_public_key .. identifier .. public_key
  local verify_ok = OpenSSLCrypto._verify_ed25519(credentials.ltpk, signature, device_info)
  assert(verify_ok, "Apple TV Pair-Verify signature invalid")

  local controller_info = public_key .. credentials.client_id .. server_public_key
  if not credentials.controller_ltpk then
    local public_ok, expanded = pcall(OpenSSLCrypto._expanded_ed25519_private_key, credentials.ltsk)
    if public_ok then
      credentials.controller_ltpk = expanded.public_key
    end
  end
  local controller_signature = OpenSSLCrypto._sign_ed25519(credentials.ltsk, controller_info, credentials.controller_ltpk)
  local response_tlv = TLV8.encode_ordered({
    { 1, credentials.client_id },
    { 10, controller_signature },
  })

  local encrypted_response = OpenSSLCrypto._chacha20_poly1305_encrypt(session_key, OpenSSLCrypto._hap_nonce("PV-Msg03"), response_tlv)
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

local PairVerify = {
  SALT = "",
  OUTPUT_INFO = "ClientEncrypt-main",
  INPUT_INFO = "ServerEncrypt-main",
}

function PairVerify.encode_start(public_key)
  local pairing_data = TLV8.encode_ordered({
    { 6, string.char(0x01) },
    { 3, public_key },
  })
  local payload = OPACK.encode(OPACK.dict({
    { "_pd", OPACK.bytes(pairing_data) },
    { "_auTy", 4 },
  }))
  return CompanionFrame.encode(CompanionFrame.PV_START, payload)
end

function PairVerify.encode_next(encrypted_data)
  local pairing_data = TLV8.encode_ordered({
    { 6, string.char(0x03) },
    { 5, encrypted_data },
  })
  local payload = OPACK.encode(OPACK.dict({
    { "_pd", OPACK.bytes(pairing_data) },
  }))
  return CompanionFrame.encode(CompanionFrame.PV_NEXT, payload)
end

function PairVerify.encode_hap_start(public_key)
  return TLV8.encode_ordered({
    { 6, string.char(0x01) },
    { 3, public_key },
  })
end

function PairVerify.encode_hap_next(encrypted_data)
  return TLV8.encode_ordered({
    { 6, string.char(0x03) },
    { 5, encrypted_data },
  })
end

local HAP_PAIRING_ERROR_NAMES = {
  [1] = "Unknown",
  [2] = "Authentication",
  [3] = "BackOff",
  [4] = "MaxPeers",
  [5] = "MaxTries",
  [6] = "Unavailable",
  [7] = "Busy",
}

local function hap_pairing_error(tlv, context)
  local raw_error = tlv[7]
  if not raw_error then return nil end
  local error_code = Bytes.read_uint_le(raw_error)
  local error_name = HAP_PAIRING_ERROR_NAMES[error_code] or "Unknown"
  local parts = {
    tostring(context or "AirPlay Pair-Verify") .. " error " .. tostring(error_code) ..
      " (" .. error_name .. ")",
  }
  if tlv[6] then
    parts[#parts + 1] = "state=M" .. tostring(Bytes.read_uint_le(tlv[6]))
  end
  if tlv[8] then
    parts[#parts + 1] = "backoff=" .. tostring(Bytes.read_uint_le(tlv[8])) .. "s"
  end
  return table.concat(parts, ", ")
end

function PairVerify.decode_hap_response(payload, context)
  local ok, tlv_or_err = pcall(TLV8.decode, payload)
  if not ok then
    Log.error("AirPlay Pair-Verify TLV decode failed: len=" .. tostring(#(payload or "")) ..
      " head=" .. Bytes.hex((payload or ""):sub(1, 32)))
    error(tlv_or_err, 2)
  end
  local tlv = tlv_or_err
  local pairing_error = hap_pairing_error(tlv, context)
  assert(not pairing_error, "Apple TV returned " .. tostring(pairing_error))
  return tlv
end

function PairVerify.decode_pairing_data(payload, context)
  local message = OPACK.decode(payload)
  assert(type(message) == "table" and message._pd and message._pd.__opack_type == "bytes", "no pairing data in Companion auth message")
  local ok, tlv_or_err = pcall(TLV8.decode, message._pd.data)
  if not ok then
    Log.error("Pair-Verify pairing data TLV decode failed: len=" .. tostring(#message._pd.data) ..
      " head=" .. Bytes.hex(message._pd.data:sub(1, 32)) ..
      " tail=" .. Bytes.hex(message._pd.data:sub(math.max(1, #message._pd.data - 31))))
    error(tlv_or_err, 2)
  end
  local tlv = tlv_or_err
  local pairing_error = hap_pairing_error(tlv, context or "Companion pairing")
  assert(not pairing_error, "Apple TV returned " .. tostring(pairing_error))
  return tlv, message
end

function PairVerify.new(credentials, crypto)
  return setmetatable({
    credentials = credentials,
    crypto = crypto or Crypto,
    keypair = nil,
    shared_secret = nil,
    output_key = nil,
    input_key = nil,
  }, { __index = PairVerify })
end

function PairVerify:start()
  local keypair = crypto_method(self.crypto, "generate_x25519_keypair")()
  assert(type(keypair) == "table" and type(keypair.public_key) == "string", "invalid X25519 keypair")
  self.keypair = keypair
  return PairVerify.encode_start(keypair.public_key)
end

function PairVerify:start_hap()
  local keypair = crypto_method(self.crypto, "generate_x25519_keypair")()
  assert(type(keypair) == "table" and type(keypair.public_key) == "string", "invalid X25519 keypair")
  self.keypair = keypair
  return PairVerify.encode_hap_start(keypair.public_key)
end

function PairVerify:finish_hap(response_body, output_info, input_info)
  assert(self.keypair, "pair verify has not started")
  local tlv = PairVerify.decode_hap_response(response_body)
  local server_public_key = tlv[3]
  local encrypted_data = tlv[5]
  assert(server_public_key and encrypted_data, "AirPlay Pair-Verify response missing public key or encrypted data")

  local encrypted_response, shared_secret = crypto_method(self.crypto, "pair_verify_response")(
    self.credentials,
    self.keypair.private_key,
    self.keypair.public_key,
    server_public_key,
    encrypted_data
  )

  self.shared_secret = shared_secret
  self.output_key = crypto_method(self.crypto, "hkdf_sha512")(
    "Control-Salt",
    output_info or "Control-Write-Encryption-Key",
    shared_secret
  )
  self.input_key = crypto_method(self.crypto, "hkdf_sha512")(
    "Control-Salt",
    input_info or "Control-Read-Encryption-Key",
    shared_secret
  )

  return PairVerify.encode_hap_next(encrypted_response), {
    output_key = self.output_key,
    input_key = self.input_key,
  }
end

function PairVerify:finish(response_frame)
  assert(self.keypair, "pair verify has not started")
  local frame = response_frame
  if type(response_frame) == "string" then
    frame = CompanionFrame.try_decode(response_frame)
  end
  assert(frame and frame.frame_type == CompanionFrame.PV_NEXT, "expected Pair-Verify next frame")

  local tlv = PairVerify.decode_pairing_data(frame.payload, "Companion Pair-Verify M2")
  local server_public_key = tlv[3]
  local encrypted_data = tlv[5]
  assert(server_public_key and encrypted_data, "Pair-Verify response missing public key or encrypted data")

  local encrypted_response, shared_secret = crypto_method(self.crypto, "pair_verify_response")(
    self.credentials,
    self.keypair.private_key,
    self.keypair.public_key,
    server_public_key,
    encrypted_data
  )

  self.shared_secret = shared_secret
  self.output_key = crypto_method(self.crypto, "hkdf_sha512")(PairVerify.SALT, PairVerify.OUTPUT_INFO, shared_secret)
  self.input_key = crypto_method(self.crypto, "hkdf_sha512")(PairVerify.SALT, PairVerify.INPUT_INFO, shared_secret)

  return PairVerify.encode_next(encrypted_response), {
    output_key = self.output_key,
    input_key = self.input_key,
  }
end

-- PairSetup: Companion Pair-Setup M1-M6 state machine (SRP-6a / HAP).
-- Depends on the SRP module above.
local PairSetup = {}

function PairSetup.new(crypto)
  return setmetatable({
    crypto = crypto or Crypto,
    auth_private = nil,  -- Ed25519 32-byte private key for this session
    auth_public = nil,   -- Ed25519 32-byte public key
    pairing_id = nil,    -- UUID string (36 chars)
    a_bytes = nil,       -- SRP client private (32 bytes random)
    A_bytes = nil,       -- SRP client public (384 bytes, g^a mod N)
    K = nil,             -- SHA-512(S): SRP session key
    session_key = nil,   -- HKDF key for ChaCha20 encryption in M5/M6
    _M1 = nil,           -- client proof
    _salt = nil,
    _B_bytes = nil,
    state = "IDLE",
  }, { __index = PairSetup })
end

function PairSetup:start()
  Log.debug("Pair-Setup M1 start: generating controller Ed25519 key and pairing id")
  local keypair = crypto_method(self.crypto, "generate_ed25519_keypair")()
  self.auth_private = keypair.private_key
  self.auth_public = keypair.public_key
  local uuid_bytes = crypto_method(self.crypto, "random_bytes")(16)
  local h = Bytes.hex(uuid_bytes)
  self.pairing_id = h:sub(1,8).."-"..h:sub(9,12).."-"..h:sub(13,16).."-"..h:sub(17,20).."-"..h:sub(21,32)
  local pairing_data = TLV8.encode_ordered({
    { 0, string.char(0x00) },  -- Method = 0 (Pair-Setup)
    { 6, string.char(0x01) },  -- SeqNo = M1
  })
  local payload = OPACK.encode(OPACK.dict({
    { "_pd", OPACK.bytes(pairing_data) },
    { "_pwTy", 1 },
  }))
  self.state = "M1_SENT"
  Log.debug("Pair-Setup M1 sent: public_key_len=" .. tostring(#self.auth_public) ..
    " pairing_id=" .. tostring(self.pairing_id))
  return CompanionFrame.encode(CompanionFrame.PS_START, payload)
end


function PairSetup:handle_m2(frame)
  Log.debug("Pair-Setup M2 received: frame_type=" .. CompanionFrame.name(frame.frame_type) ..
    " payload_len=" .. tostring(#(frame.payload or "")))
  assert(self.state == "M1_SENT", "unexpected M2 in state " .. self.state)
  local tlv = PairVerify.decode_pairing_data(frame.payload, "Companion Pair-Setup M2")
  local salt = tlv[2]
  local B_bytes = tlv[3]
  assert(salt and #salt == 16, "SRP salt must be 16 bytes, got " .. tostring(salt and #salt))
  assert(B_bytes and #B_bytes == 384, "SRP server public key must be 384 bytes")
  self._salt = salt
  self._B_bytes = B_bytes
  self.state = "M2_RECEIVED"
  Log.debug("Pair-Setup M2 parsed: salt_len=" .. tostring(#salt) ..
    " server_public_len=" .. tostring(#B_bytes))
  return salt, B_bytes
end


function PairSetup:compute_m3(pin)
  Log.debug("Pair-Setup M3 compute started: deriving SRP proof from PIN")
  assert(self.state == "M2_RECEIVED", "must receive M2 before computing M3")
  self.a_bytes = crypto_method(self.crypto, "random_bytes")(32)
  Log.debug("Pair-Setup M3 progress: random SRP secret generated")
  local ok, err = pcall(function()
    self.A_bytes = SRP.compute_A(self.a_bytes)
    Log.debug("Pair-Setup M3 progress: SRP public key computed")
    local x = SRP.compute_x(self._salt, pin)
    Log.debug("Pair-Setup M3 progress: SRP x computed")
    local u = SRP.compute_u(self.A_bytes, self._B_bytes)
    Log.debug("Pair-Setup M3 progress: SRP u computed")
    self.K = SRP.compute_session_key(self._B_bytes, self.a_bytes, x, u)
    Log.debug("Pair-Setup M3 progress: SRP session key computed")
  end)
  if not ok then
    error(err, 2)
  end
  self._M1 = SRP.compute_M1(self.A_bytes, self._B_bytes, self.K, self._salt)
  Log.debug("Pair-Setup M3 progress: SRP client proof computed")
  local pairing_data = TLV8.encode_ordered({
    { 6, string.char(0x03) },  -- SeqNo = M3
    { 3, self.A_bytes },       -- PublicKey = A (384 bytes)
    { 4, self._M1 },           -- Proof = M1 (64 bytes)
  })
  local payload = OPACK.encode(OPACK.dict({
    { "_pd", OPACK.bytes(pairing_data) },
    { "_pwTy", 1 },
  }))
  self.state = "M3_SENT"
  Log.debug("Pair-Setup M3 sent: client_public_len=" .. tostring(#self.A_bytes) ..
    " proof_len=" .. tostring(#self._M1))
  return CompanionFrame.encode(CompanionFrame.PS_NEXT, payload)
end


function PairSetup:handle_m4(frame)
  Log.debug("Pair-Setup M4 received: frame_type=" .. CompanionFrame.name(frame.frame_type) ..
    " payload_len=" .. tostring(#(frame.payload or "")))
  assert(self.state == "M3_SENT", "unexpected M4 in state " .. self.state)
  local tlv = PairVerify.decode_pairing_data(frame.payload, "Companion Pair-Setup M4")
  local atv_M2 = tlv[4]
  assert(atv_M2 and #atv_M2 == 64, "server M4 proof must be 64 bytes")
  Log.debug("Pair-Setup M4 progress: verifying server proof")
  assert(SRP.verify_M2(self.A_bytes, self._M1, self.K, atv_M2), "SRP M2 proof verification failed")
  Log.debug("Pair-Setup M4 progress: server proof verified")
  self.session_key = crypto_method(self.crypto, "hkdf_sha512")(
    "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info", self.K)
  self.state = "M4_VERIFIED"
  Log.debug("Pair-Setup M4 verified: encryption key derived")
end


function PairSetup:compute_m5()
  Log.debug("Pair-Setup M5 compute started: signing controller identity")
  assert(self.state == "M4_VERIFIED", "must verify M4 before computing M5")
  local encrypted = self:_compute_m5_encrypted()
  Log.debug("Pair-Setup M5 progress: identity signed and encrypted")
  local pairing_data = TLV8.encode_ordered({
    { 6, string.char(0x05) },  -- SeqNo = M5
    { 5, encrypted },          -- EncryptedData
  })
  local payload = OPACK.encode(OPACK.dict({
    { "_pd", OPACK.bytes(pairing_data) },
    { "_pwTy", 1 },
  }))
  self.state = "M5_SENT"
  Log.debug("Pair-Setup M5 sent: encrypted_len=" .. tostring(#encrypted))
  return CompanionFrame.encode(CompanionFrame.PS_NEXT, payload)
end

function PairSetup:_compute_m5_encrypted()
  local ios_device_x = crypto_method(self.crypto, "hkdf_sha512")(
    "Pair-Setup-Controller-Sign-Salt", "Pair-Setup-Controller-Sign-Info", self.K)
  local device_info = ios_device_x .. self.pairing_id .. self.auth_public
  local signature = crypto_method(self.crypto, "ed25519_sign")(self.auth_private, device_info)
  local inner_tlv = TLV8.encode_ordered({
    { 1, self.pairing_id },
    { 3, self.auth_public },
    { 10, signature },
  })
  local nonce = string.rep("\0", 4) .. "PS-Msg05"  -- 12-byte nonce for ChaCha20
  return crypto_method(self.crypto, "encrypt")(self.session_key, inner_tlv, "", nonce)
end


function PairSetup:handle_m6(frame)
  Log.debug("Pair-Setup M6 received: frame_type=" .. CompanionFrame.name(frame.frame_type) ..
    " payload_len=" .. tostring(#(frame.payload or "")))
  assert(self.state == "M5_SENT", "unexpected M6 in state " .. self.state)
  local tlv = PairVerify.decode_pairing_data(frame.payload, "Companion Pair-Setup M6")
  local encrypted_data = tlv[5]
  assert(encrypted_data, "server M6 encrypted data missing")
  Log.debug("Pair-Setup M6 progress: encrypted_len=" .. tostring(#encrypted_data) .. ", decrypting")
  local nonce = string.rep("\0", 4) .. "PS-Msg06"
  local decrypted = crypto_method(self.crypto, "decrypt")(self.session_key, encrypted_data, "", nonce)
  assert(decrypted, "M6 decrypt failed")
  Log.debug("Pair-Setup M6 progress: decrypted_len=" .. tostring(#decrypted))
  local inner = TLV8.decode(decrypted)
  local atv_id = inner[1]
  local atv_ltpk = inner[3]
  assert(atv_id and atv_ltpk, "M6 response missing identifier or public key")
  -- Note: pyatv also leaves atv_signature verification as a TODO
  local credentials_str = table.concat({
    Bytes.hex(atv_ltpk),
    Bytes.hex(self.auth_private),
    Bytes.hex(atv_id),
    Bytes.hex(self.pairing_id),
  }, ":")
  self.state = "PAIRED"
  Log.debug("Pair-Setup M6 parsed: atv_id_len=" .. tostring(#atv_id) ..
    " atv_public_key_len=" .. tostring(#atv_ltpk))
  return Credentials.parse(credentials_str)
end


local CompanionSession = {}
CompanionSession.AUTH_TAG_LENGTH = 16

function CompanionSession.new(output_key, input_key, crypto)
  return setmetatable({
    output_key = output_key,
    input_key = input_key,
    crypto = crypto or Crypto,
    out_counter = 0,
    in_counter = 0,
  }, { __index = CompanionSession })
end

function CompanionSession:encode_frame(frame_type, payload)
  assert(type(payload) == "string", "payload must be a string")
  if #payload == 0 then
    return CompanionFrame.encode(frame_type, payload)
  end

  local encrypted_length = #payload + CompanionSession.AUTH_TAG_LENGTH
  local header = string.char(frame_type) .. Bytes.u24be(encrypted_length)
  local nonce = Bytes.uint_le(self.out_counter, 12)
  self.out_counter = self.out_counter + 1
  local encrypted = crypto_method(self.crypto, "encrypt")(self.output_key, payload, header, nonce)
  assert(#encrypted == encrypted_length, "encrypted Companion payload length must include auth tag")
  return header .. encrypted
end

function CompanionSession:try_decode(buffer)
  if #buffer < 4 then
    return nil, buffer
  end

  local frame_type = buffer:byte(1)
  local encrypted_length = Bytes.read_u24be(buffer, 2)
  local frame_end = 4 + encrypted_length
  if #buffer < frame_end then
    return nil, buffer
  end

  local header = buffer:sub(1, 4)
  local payload = buffer:sub(5, frame_end)
  if #payload > 0 then
    local nonce = Bytes.uint_le(self.in_counter, 12)
    self.in_counter = self.in_counter + 1
    payload = crypto_method(self.crypto, "decrypt")(self.input_key, payload, header, nonce)
  end

  return {
    frame_type = frame_type,
    encrypted_length = encrypted_length,
    payload = payload,
    length = #payload,
  }, buffer:sub(frame_end + 1)
end

local function enforce_buffer_limit(owner, field, max_bytes, label)
  local value = owner[field] or ""
  if max_bytes and max_bytes > 0 and #value > max_bytes then
    owner[field] = ""
    error(tostring(label or field) .. " exceeded " .. tostring(max_bytes) .. " bytes")
  end
  return value
end

local HAPSession = {}
HAPSession.FRAME_LENGTH = 1024
HAPSession.AUTH_TAG_LENGTH = 16
HAPSession.MAX_ENCRYPTED_BUFFER_BYTES = 65536

function HAPSession.new(output_key, input_key, crypto)
  return setmetatable({
    output_key = output_key,
    input_key = input_key,
    crypto = crypto or Crypto,
    out_counter = 0,
    in_counter = 0,
    encrypted_buffer = "",
  }, { __index = HAPSession })
end

function HAPSession:nonce(counter)
  return string.rep("\0", 4) .. Bytes.uint_le(counter, 8)
end

function HAPSession:encrypt(data)
  assert(type(data) == "string", "HAP plaintext must be a string")
  local out = {}
  local index = 1
  while index <= #data do
    local frame = data:sub(index, index + HAPSession.FRAME_LENGTH - 1)
    index = index + HAPSession.FRAME_LENGTH
    local length = Bytes.uint_le(#frame, 2)
    local nonce = self:nonce(self.out_counter)
    self.out_counter = self.out_counter + 1
    out[#out + 1] = length .. crypto_method(self.crypto, "encrypt")(self.output_key, frame, length, nonce)
  end
  return table.concat(out)
end

function HAPSession:decrypt(data)
  assert(type(data) == "string", "HAP ciphertext must be a string")
  self.encrypted_buffer = self.encrypted_buffer .. data
  enforce_buffer_limit(self, "encrypted_buffer", HAPSession.MAX_ENCRYPTED_BUFFER_BYTES, "HAP encrypted buffer")
  local out = {}

  while #self.encrypted_buffer >= 2 do
    local length = Bytes.read_u16le(self.encrypted_buffer, 1)
    local frame_end = 2 + length + HAPSession.AUTH_TAG_LENGTH
    if #self.encrypted_buffer < frame_end then
      break
    end

    local aad = self.encrypted_buffer:sub(1, 2)
    local encrypted = self.encrypted_buffer:sub(3, frame_end)
    local nonce = self:nonce(self.in_counter)
    self.in_counter = self.in_counter + 1
    out[#out + 1] = crypto_method(self.crypto, "decrypt")(self.input_key, encrypted, aad, nonce)
    self.encrypted_buffer = self.encrypted_buffer:sub(frame_end + 1)
  end

  return table.concat(out)
end

local Companion = {
  state = "DISCONNECTED",
  port = 49153,
  tx = 0,
  -- Test observability seam; off by default so the controller holds no
  -- request objects resident for it.
  record_history = false,
  sent_messages = {},
  sent_messages_max = 100,
  pending_commands_max = 50,
  -- Bounds one frame, not one read. Kept modest because the receive accumulator
  -- is a plain string concat, so a large ceiling costs quadratic copying.
  max_frame_bytes = 262144,
  watchdog_interval_ms = 60000,
  -- Applies only before the session carries commands; after that silence is
  -- normal and the keepalive governs.
  watchdog_stale_ms = 90000,
  keepalive_idle_ms = 120000,
  -- Not a multiple of watchdog_interval_ms: on the tick boundary detection
  -- slips an extra tick.
  keepalive_timeout_ms = 45000,
  credentials = nil,
  client = nil,
  app_list = {},
  current_app = nil,
  now_playing = {},
  -- Bumped per ACTIVE session. A confirm/retry from an older generation is
  -- stale (a reconnect happened) and is dropped.
  session_generation = 0,
  -- A flag rather than a queued HID command: queued commands survive
  -- reconnects, so an unreachable Apple TV would replay the tap later.
  menu_tap_on_select_pending = false,
  -- ON arrives several times per user action (room select plus source select).
  menu_tap_debounce_ms = 3000,
  menu_tap_last_at_ms = nil,
  menu_tap_grace_ms = 250,
  menu_tap_timer = "AppleTV_menu_tap_on_select",
  -- tvOS reads a hold from the gap between _hBtS 1 and 2, so Control Center
  -- needs a real delay rather than a second tap.
  hold_timer = "AppleTV_hid_hold",
  hold_ms = 1000,
  -- A Navigator long press or keypad press holds until its release arrives.
  held_button = nil,
  hold_release_timer = "AppleTV_hid_hold_release",
  attention_state = nil,
  launch = {
    timer = "AppleTV_launch_confirm",
    confirm_timeout_ms = 5000,
    max_attempts = 2,
    pending = nil,
    deferred = nil,
    defer_window_ms = 15000,
  },
}

function Companion.record_sent_message(request)
  if not Companion.record_history then
    return
  end
  local messages = Companion.sent_messages
  if type(messages) ~= "table" then
    return
  end
  messages[#messages + 1] = request
  local max = tonumber(Companion.sent_messages_max) or 0
  if max <= 0 then
    Companion.sent_messages = {}
    return
  end
  while #messages > max do
    table.remove(messages, 1)
  end
end

local AirPlay = {
  port = nil,
  txt = {},
  credentials = nil,
  control_client = nil,
  monitor_enabled = false,
  monitor_state = "Stopped",
  monitor_retry_ms = 15000,
  -- A powered-off Apple TV is the normal overnight state, and a discovery +
  -- connect + pair-verify every 15s forever is a lot of work for nothing.
  monitor_retry_max_ms = 300000,
  monitor_retry_attempts = 0,
  monitor_stall_logged = false,
  refused_attempts = 0,
  -- Nothing else guards discovery + TCP + pair-verify, so a start that never
  -- called back used to strand the monitor in DISCOVERING forever.
  monitor_start_timeout_ms = 30000,
  monitor_heartbeat_ms = 30000,
  monitor_stale_ms = 90000,
  receive_buffer_max = 65536,
  monitor_last_activity_ms = nil,
}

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

local AirPlayHTTP = {}

function AirPlayHTTP.format_request(method, path, host, port, headers, body, protocol)
  method = method or "GET"
  path = path or "/"
  protocol = protocol or "HTTP/1.1"
  body = body or ""
  headers = headers or {}

  local ordered = {
    { "Host", tostring(host) .. ":" .. tostring(port) },
    { "User-Agent", headers["User-Agent"] or "AirPlay/550.10" },
    { "Connection", headers["Connection"] or "keep-alive" },
  }
  local seen = { Host = true, ["User-Agent"] = true, Connection = true }
  if body ~= "" or method == "POST" or method == "PUT" then
    ordered[#ordered + 1] = { "Content-Length", tostring(#body) }
    seen["Content-Length"] = true
  end
  for key, value in pairs(headers) do
    if not seen[key] then
      ordered[#ordered + 1] = { key, tostring(value) }
    end
  end

  local lines = { method .. " " .. path .. " " .. protocol }
  for _, header in ipairs(ordered) do
    lines[#lines + 1] = header[1] .. ": " .. header[2]
  end
  lines[#lines + 1] = ""
  lines[#lines + 1] = ""
  return table.concat(lines, "\r\n") .. body
end

function AirPlayHTTP.try_parse_response(buffer)
  local header_end = buffer:find("\r\n\r\n", 1, true)
  if not header_end then
    return nil, buffer
  end

  local header_block = buffer:sub(1, header_end - 1)
  local body_start = header_end + 4
  local first_line, rest = header_block:match("^([^\r\n]+)\r\n?(.*)$")
  if not first_line then
    return nil, nil
  end
  local protocol, status_text = first_line:match("^(%S+)%s+(.+)$")
  local status = tonumber((status_text or ""):match("^(%d+)")) or 0
  local headers = {}
  for line in tostring(rest):gmatch("([^\r\n]+)") do
    local key, value = line:match("^([^:]+):%s*(.*)$")
    if key then
      headers[key:lower()] = value
      headers[key] = value
    end
  end
  local content_length = tonumber(headers["content-length"] or headers["Content-Length"] or "0") or 0
  local response_end = body_start + content_length - 1
  if #buffer < response_end then
    return nil, buffer
  end

  return {
    protocol = protocol,
    status = status,
    status_text = status_text,
    headers = headers,
    body = buffer:sub(body_start, response_end),
    raw_headers = header_block,
  }, buffer:sub(response_end + 1)
end

function AirPlayHTTP.format_response(status, reason, headers, body, protocol)
  status = status or 200
  reason = reason or "OK"
  protocol = protocol or "HTTP/1.1"
  headers = headers or {}
  body = body or ""

  local lines = { protocol .. " " .. tostring(status) .. " " .. tostring(reason) }
  local has_content_length = false
  for key, value in pairs(headers) do
    if string.lower(tostring(key)) == "content-length" then
      has_content_length = true
    end
    lines[#lines + 1] = tostring(key) .. ": " .. tostring(value)
  end
  if not has_content_length then
    lines[#lines + 1] = "Content-Length: " .. tostring(#body)
  end
  lines[#lines + 1] = ""
  lines[#lines + 1] = ""
  return table.concat(lines, "\r\n") .. body
end

function AirPlayHTTP.try_parse_request(buffer)
  local header_end = buffer:find("\r\n\r\n", 1, true)
  if not header_end then
    return nil, buffer
  end

  local header_block = buffer:sub(1, header_end - 1)
  local body_start = header_end + 4
  local first_line, rest = header_block:match("^([^\r\n]+)\r\n?(.*)$")
  if not first_line then
    return nil, nil
  end
  local method, path, protocol = first_line:match("^(%S+)%s+(%S+)%s+(%S+)$")
  if not method then
    return nil, nil
  end
  local headers = {}
  for line in tostring(rest):gmatch("([^\r\n]+)") do
    local key, value = line:match("^([^:]+):%s*(.*)$")
    if key then
      headers[string.lower(key)] = value
      headers[key] = value
    end
  end
  local content_length = tonumber(headers["content-length"] or headers["Content-Length"] or "0") or 0
  local request_end = body_start + content_length - 1
  if #buffer < request_end then
    return nil, buffer
  end
  return {
    method = method,
    path = path,
    protocol = protocol,
    headers = headers,
    body = buffer:sub(body_start, request_end),
    raw_headers = header_block,
  }, buffer:sub(request_end + 1)
end

function Companion.next_x()
  Companion.tx = Companion.tx + 1
  return Companion.tx
end

function Companion.build_request(identifier, content, message_type)
  return {
    _i = identifier,
    _t = message_type or 2,
    _x = Companion.next_x(),
    _c = content or {},
  }
end

function Companion.content_entries(identifier, content)
  content = content or {}
  local preferred = {
    _launchApp = { "_bundleID", "_urlS" },
    _hidC = { "_hBtS", "_hidC" },
    _sessionStart = { "_srvT", "_sid" },
    _sessionStop = { "_srvT", "_sid" },
    TVRCSessionStart = { "ProtocolVersionKey" },
  }

  local seen = {}
  local entries = {}
  for _, key in ipairs(preferred[identifier] or {}) do
    if content[key] ~= nil then
      entries[#entries + 1] = { key, content[key] }
      seen[key] = true
    end
  end

  local extra = {}
  for key in pairs(content) do
    if not seen[key] then
      extra[#extra + 1] = key
    end
  end
  table.sort(extra)
  for _, key in ipairs(extra) do
    entries[#entries + 1] = { key, content[key] }
  end

  return entries
end

function Companion.encode_request_payload(request)
  return OPACK.encode(OPACK.dict({
    { "_i", request._i },
    { "_t", request._t },
    { "_c", OPACK.dict(Companion.content_entries(request._i, request._c)) },
    { "_x", request._x },
  }))
end

function Companion.encode_opack_request(identifier, content, message_type)
  local request = Companion.build_request(identifier, content, message_type)
  local payload = Companion.encode_request_payload(request)
  local session = Companion.client and Companion.client.session
  local frame = session and session:encode_frame(CompanionFrame.E_OPACK, payload) or CompanionFrame.encode(CompanionFrame.E_OPACK, payload)
  return request, frame
end

function Companion.send_opack(identifier, content, message_type, options)
  if Companion.client and Companion.client.send_or_queue_opack then
    return Companion.client:send_or_queue_opack(identifier, content, message_type, options)
  end

  local request, frame = Companion.encode_opack_request(identifier, content, message_type)
  Companion.record_sent_message(request)

  Log.debug("queued Companion request " .. identifier)

  return request, frame
end

function Companion.app_name_for_bundle(bundle_id)
  if not bundle_id or type(Companion.app_list) ~= "table" then
    return nil
  end
  return Companion.app_list[bundle_id]
end

function Companion.set_current_app(bundle_id_or_url)
  if type(bundle_id_or_url) ~= "string" or bundle_id_or_url == "" then
    return nil
  end
  local app = {
    identifier = bundle_id_or_url,
    name = Companion.app_name_for_bundle(bundle_id_or_url) or bundle_id_or_url,
  }
  Companion.current_app = app
  return app
end

function Companion.launch_app(bundle_id_or_url, options)
  assert(type(bundle_id_or_url) == "string" and bundle_id_or_url ~= "", "bundle id or URL required")
  local key = string.match(bundle_id_or_url, "^[%a][%w+.-]*:") and "_urlS" or "_bundleID"
  -- Published only once the launch is confirmed, so an abandoned launch never
  -- leaves the property claiming an app that never came up.
  return Companion.send_opack("_launchApp", { [key] = bundle_id_or_url }, 2, options)
end

function Companion.fetch_apps()
  return Companion.send_opack("FetchLaunchableApplicationsEvent", {}, 2)
end

function Companion.parse_app_list(content)
  local apps = {}
  local rows = {}
  if type(content) ~= "table" then
    return apps, rows
  end

  for bundle_id, name in pairs(content) do
    if type(bundle_id) == "string" and type(name) == "string" then
      apps[bundle_id] = name
      rows[#rows + 1] = { name = name, identifier = bundle_id }
    end
  end
  table.sort(rows, function(a, b)
    return string.lower(a.name) < string.lower(b.name)
  end)
  return apps, rows
end

function Companion.app_display_name(app)
  if type(app) ~= "table" then return "" end
  return tostring(app.name or app.identifier or "") .. " | " .. tostring(app.identifier or "")
end

function Companion.app_selector_items(rows)
  local items = { "" }
  for _, app in ipairs(rows or {}) do
    local item = Companion.app_display_name(app):gsub(",", " ")
    if item ~= " | " then
      items[#items + 1] = item
    end
  end
  return items
end

function Companion.resolve_app_selection(selection)
  selection = tostring(selection or "")
  if selection == "" then return nil end
  if Companion.app_list[selection] then return selection end

  for _, app in ipairs(Companion.app_list_rows or {}) do
    if selection == Companion.app_display_name(app) then
      return app.identifier
    end
  end
  return Companion.find_app_by_name(selection)
end

function Companion.normalize_app_name(name)
  name = tostring(name or ""):lower()
  return (name:gsub("[^%w]", ""))
end

function Companion.looks_like_launch_identifier(value)
  value = tostring(value or "")
  if value == "" then return false end
  if value:match("^[%a][%w+.-]*:") then return true end
  return value:find(".", 1, true) ~= nil
end

-- Plain containment is too blunt: "MLB TV" drags in the Apple "TV" app and
-- every launch turns ambiguous, so candidates are ranked rather than collected.
function Companion.fuzzy_match_score(needle, candidate)
  if needle == "" or candidate == "" then return nil end
  if candidate == needle then return 400 end

  local at = candidate:find(needle, 1, true)
  if at then
    -- "Max" in "HBO Max": the entry closest in length is the likeliest intent.
    return 300 - math.min(#candidate - #needle, 99) + (at == 1 and 1 or 0)
  end

  at = needle:find(candidate, 1, true)
  if at then
    -- "MLB" for "MLB TV". Stubs and filler words carry no identity.
    if #candidate < 3 then return nil end
    -- An entry that starts or ends the request carries its identity ("MLB" in
    -- "MLB TV", "ESPN" in "WatchESPN"); one buried mid-request has to earn it.
    local anchored = at == 1 or needle:sub(-#candidate) == candidate
    if not anchored and #candidate * 2 < #needle then return nil end
    return 200 + math.min(#candidate, 99)
  end

  return nil
end

local function app_bundle_tiebreak_score(app, normalized_name, preferred_bundle_id)
  local normalized_id = Companion.normalize_app_name(app and app.identifier)
  local normalized_preferred = Companion.normalize_app_name(preferred_bundle_id)
  if normalized_preferred ~= "" and normalized_id == normalized_preferred then
    return 10000
  end
  if normalized_id == normalized_name then
    return 9000
  end
  local at = normalized_id:find(normalized_name, 1, true)
  if at then
    return 8000 - math.min(#normalized_id - #normalized_name, 999) - math.min(at - 1, 99)
  end
  return 0
end

local function choose_app_candidate(candidates, normalized_name, preferred_bundle_id)
  if #candidates == 0 then return nil end
  table.sort(candidates, function(a, b)
    if a.match_score ~= b.match_score then
      return a.match_score > b.match_score
    end
    local a_bundle_score = app_bundle_tiebreak_score(a, normalized_name, preferred_bundle_id)
    local b_bundle_score = app_bundle_tiebreak_score(b, normalized_name, preferred_bundle_id)
    if a_bundle_score ~= b_bundle_score then
      return a_bundle_score > b_bundle_score
    end
    return tostring(a.identifier or ""):lower() < tostring(b.identifier or ""):lower()
  end)
  return candidates[1].identifier
end

function Companion.find_app_by_exact_name(name, preferred_bundle_id)
  local normalized = Companion.normalize_app_name(name)
  if normalized == "" then return nil end

  local matches = {}
  for _, app in ipairs(Companion.app_list_rows or {}) do
    if Companion.normalize_app_name(app.name) == normalized then
      matches[#matches + 1] = {
        name = app.name,
        identifier = app.identifier,
        match_score = 1,
      }
    end
  end
  return choose_app_candidate(matches, normalized, preferred_bundle_id)
end

-- com.espn.score_center and com.espn.ScoreCenter normalize alike, which is how
-- another platform's id can stand in for the Apple TV one.
function Companion.find_app_by_bundle_id(bundle_id)
  local normalized = Companion.normalize_app_name(bundle_id)
  if normalized == "" then return nil end

  local match
  for _, app in ipairs(Companion.app_list_rows or {}) do
    if Companion.normalize_app_name(app.identifier) == normalized then
      if match and match ~= app.identifier then
        return nil, "multiple apps match bundle id " .. tostring(bundle_id)
      end
      match = app.identifier
    end
  end
  return match
end

function Companion.find_app_by_name(name, preferred_bundle_id)
  local exact_match = Companion.find_app_by_exact_name(name, preferred_bundle_id)
  if exact_match then return exact_match end

  local normalized = Companion.normalize_app_name(name)
  if #normalized < 3 then return nil end

  -- Prefixes are less surprising than containment: "MLB" is the leading
  -- identity in "MLB TV", while the generic "TV" suffix is not.
  local prefix_matches = {}
  for _, app in ipairs(Companion.app_list_rows or {}) do
    local candidate = Companion.normalize_app_name(app.name)
    local score
    if candidate:sub(1, #normalized) == normalized then
      score = 2000 - math.min(#candidate - #normalized, 999)
    elseif #candidate >= 3 and normalized:sub(1, #candidate) == candidate then
      score = 1000 + math.min(#candidate, 999)
    end
    if score then
      prefix_matches[#prefix_matches + 1] = {
        name = app.name,
        identifier = app.identifier,
        match_score = score,
      }
    end
  end
  local prefix_match = choose_app_candidate(prefix_matches, normalized, preferred_bundle_id)
  if prefix_match then return prefix_match end

  local fuzzy_matches = {}
  for _, app in ipairs(Companion.app_list_rows or {}) do
    local score = Companion.fuzzy_match_score(normalized, Companion.normalize_app_name(app.name))
    if not score then
      local app_id = Companion.normalize_app_name(app.identifier)
      if app_id ~= "" and app_id:find(normalized, 1, true) then
        score = 100
      end
    end
    if score then
      fuzzy_matches[#fuzzy_matches + 1] = {
        name = app.name,
        identifier = app.identifier,
        match_score = score,
      }
    end
  end
  return choose_app_candidate(fuzzy_matches, normalized, preferred_bundle_id)
end

function Companion.render_current_app(app)
  if type(app) ~= "table" then
    return ""
  end
  if app.name and app.identifier and app.name ~= app.identifier then
    return app.name .. " | " .. app.identifier
  end
  return app.identifier or app.name or ""
end

function Companion.render_now_playing(now_playing)
  if type(now_playing) ~= "table" then
    return ""
  end
  local title = now_playing.title or now_playing.name
  local artist = now_playing.artist
  local album = now_playing.album
  local parts = {}
  if title and title ~= "" then parts[#parts + 1] = title end
  if artist and artist ~= "" then parts[#parts + 1] = artist end
  if album and album ~= "" then parts[#parts + 1] = album end
  return table.concat(parts, " - ")
end

-- One payload shape for all three: state 1 asleep, 2 screensaver, 3 awake, 4 Home screen.
local ATTENTION_MESSAGES = { SystemStatus = true, TVSystemStatus = true, FetchAttentionState = true }

function Companion.update_from_message(message)
  if type(message) ~= "table" then
    return nil
  end

  local changed = {}
  local content = type(message._c) == "table" and message._c or {}

  if ATTENTION_MESSAGES[message._i] and tonumber(content.state) then
    Log.debug("Companion " .. message._i .. ": state=" .. tostring(content.state))
    changed.attention = tonumber(content.state)
  end

  if message._i == "FetchLaunchableApplicationsEvent" and message._t == 3 then
    local apps, rows = Companion.parse_app_list(content)
    Companion.app_list = apps
    Companion.app_list_rows = rows
    changed.app_list = true
    if Companion.current_app and Companion.current_app.identifier then
      Companion.set_current_app(Companion.current_app.identifier)
      changed.current_app = true
    end
  end

  local launched = content._bundleID or content._urlS or content.bundleID or content.bundle_id
  if message._i == "_launchApp" and launched then
    Companion.set_current_app(launched)
    changed.current_app = true
  end

  local app_id = content.app_id or content.appID or content.bundleID or content._bundleID
  local app_name = content.app or content.appName or content.name
  if app_id or (message._i == "CurrentApp" and app_name) then
    Companion.current_app = {
      identifier = app_id or app_name,
      name = app_name or Companion.app_name_for_bundle(app_id) or app_id,
    }
    changed.current_app = true
    -- A device report, not the value we set optimistically at launch time.
    changed.observed_app = app_id or app_name
  end

  local title = content.title or content._title
  if not title and message._i == "NowPlaying" then
    title = content.name
  end
  local artist = content.artist or content._artist
  local album = content.album or content._album
  if title or artist or album or content.duration or content.position then
    Companion.now_playing = {
      title = title,
      artist = artist,
      album = album,
      duration = content.duration,
      position = content.position,
      repeat_state = content.repeat_state or content["repeat"],
      shuffle = content.shuffle,
    }
    changed.now_playing = true
  end

  return next(changed) and changed or nil
end

local HID_COMMANDS = {
  UP = 1,
  DOWN = 2,
  LEFT = 3,
  RIGHT = 4,
  MENU = 5,
  SELECT = 6,
  HOME = 7,
  VOLUME_UP = 8,
  VOLUME_DOWN = 9,
  SLEEP = 12,
  WAKE = 13,
  PLAY_PAUSE = 14,
  CHANNEL_UP = 15,
  CHANNEL_DOWN = 16,
  GUIDE = 17,
  PAGE_UP = 18,
  PAGE_DOWN = 19,
}

function Companion.button(name, state, options)
  local command = HID_COMMANDS[name]
  assert(command, "unsupported HID command: " .. tostring(name))
  return Companion.send_opack("_hidC", {
    _hidC = command,
    _hBtS = state or 2,
  }, 2, options)
end

function Companion.button_action(name, action, options)
  action = string.lower(tostring(action or "single"))
  if action == "singletap" or action == "tap" or action == "single" or action == "" then
    return { Companion.button(name, 1, options), Companion.button(name, 2, options) }
  end
  if action == "doubletap" or action == "double" then
    return {
      Companion.button(name, 1, options),
      Companion.button(name, 2, options),
      Companion.button(name, 1, options),
      Companion.button(name, 2, options),
    }
  end
  if action == "hold" or action == "longpress" or action == "long_press" then
    return { Companion.button(name, 1, options), Companion.button(name, 2, options) }
  end
  if action == "down" or action == "press" or action == "start" then
    return { Companion.button(name, 1, options) }
  end
  if action == "up" or action == "release" or action == "stop" then
    return { Companion.button(name, 2, options) }
  end
  error("unsupported HID action: " .. tostring(action))
end

local C4Driver
local C4MiniApps
local CompanionClient = {}

function CompanionClient.new(options)
  options = options or {}
  return setmetatable({
    host = options.host,
    port = options.port or 49153,
    credentials = options.credentials,
    crypto = options.crypto or Crypto,
    transport = options.transport,
    buffer = "",
    verifier = nil,
    pair_setup = nil,
    pending_pair_setup = false,
    pending_pair_verify_keys = nil,
    session = nil,
    session_local_sid = nil,
    session_remote_sid = nil,
    session_start_xid = nil,
    pending_responses = {},
    response_timeout_ms = options.response_timeout_ms or 30000,
    pending_commands = {},
    startup_steps = nil,
    startup_index = 0,
    startup_in_progress = false,
    post_session_started = false,
    tv_rc_session_xid = nil,
    last_rx_ms = nil,
    last_tx_ms = nil,
    session_active_since_ms = nil,
    injected_transport = options.transport ~= nil,
    connecting = false,
    connected = false,
    state = "DISCONNECTED",
    on_state = options.on_state,
    on_message = options.on_message,
    on_paired = options.on_paired,
    on_pair_setup_m2 = options.on_pair_setup_m2,
    on_connection_refused = options.on_connection_refused,
  }, { __index = CompanionClient })
end

function CompanionClient:now_ms()
  if C4Driver and C4Driver.now_ms then
    return C4Driver.now_ms()
  end
  return clock_ms()
end

function CompanionClient:mark_tx()
  self.last_tx_ms = self:now_ms()
end

function CompanionClient:mark_rx()
  self.last_rx_ms = self:now_ms()
end

function CompanionClient:clear_runtime_state(options)
  options = options or {}
  if self.tv_rc_session_xid and C4Driver and C4Driver.cancel_timer then
    C4Driver.cancel_timer("AppleTV_tv_rc_session_start_timeout")
  end
  self.connecting = false
  self.connected = false
  self.verifier = nil
  self.pair_setup = nil
  self.pending_pair_setup = false
  self.pending_pair_verify_keys = nil
  self.session = nil
  self.session_local_sid = nil
  self.session_remote_sid = nil
  self.session_start_xid = nil
  self.startup_steps = nil
  self.startup_index = 0
  self.startup_in_progress = false
  self.post_session_started = false
  self.tv_rc_session_xid = nil
  self.session_active_since_ms = nil
  self.keepalive_sent_at_ms = nil
  self.buffer = ""
  self.pending_responses = {}
  if options.clear_pending_commands then
    self.pending_commands = {}
  end
  -- A launch that was still awaiting confirmation does not survive a session
  -- teardown; the reconnect will start a fresh generation.
  if C4Driver and C4Driver.reset_launch then
    C4Driver.reset_launch("session teardown")
  end
end

function CompanionClient:set_state(state)
  if self.state ~= state then
    Log.debug("Companion state: " .. tostring(self.state) .. " -> " .. tostring(state))
  else
    Log.debug("Companion state: " .. tostring(state))
  end
  self.state = state
  if self.on_state then
    self.on_state(state)
  end
end

function CompanionClient:send_raw(frame)
  assert(type(frame) == "string", "frame must be a string")
  assert(self.transport, "Companion transport is not connected")
  if Log.is_debug() then
    if #frame >= 4 then
      local frame_type = frame:byte(1)
      local length = Bytes.read_u24be(frame, 2)
      Log.debug("Companion send frame: type=" .. CompanionFrame.name(frame_type) ..
        " payload_len=" .. tostring(length))
    else
      Log.debug("Companion send raw bytes: len=" .. tostring(#frame))
    end
  end
  self:mark_tx()
  if self.transport.Write then
    return self.transport:Write(frame)
  end
  if self.transport.write then
    return self.transport:write(frame)
  end
  if self.transport.send then
    return self.transport:send(frame)
  end
  error("Companion transport has no write method")
end

function CompanionClient:send(frame)
  return self:send_raw(frame)
end

function CompanionClient:close(options)
  options = options or {}
  if self.session then
    pcall(function()
      for _, event in ipairs({ "_iMC", "SystemStatus", "TVSystemStatus" }) do
        self:send_opack("_interest", { _deregEvents = OPACK.array({ event }) }, 1)
      end
    end)
  end
  if self.session and self.session_local_sid and self.session_remote_sid then
    local sid = OPACK.int64(self.session_remote_sid, self.session_local_sid)
    pcall(function()
      self:send_opack("_sessionStop", {
        _srvT = "com.apple.tvremoteservices",
        _sid = sid,
      }, 2)
    end)
  end
  if self.session then
    pcall(function()
      self:send_opack("_touchStop", { _i = 1 }, 2)
    end)
    pcall(function()
      self:send_opack("_tiStop", {}, 2)
    end)
  end
  if self.transport and self.transport.Close then
    self.transport:Close()
  elseif self.transport and self.transport.close then
    self.transport:close()
  end
  self.transport = nil
  self:clear_runtime_state({
    clear_pending_commands = options.clear_pending_commands ~= false,
  })
  self:set_state("DISCONNECTED")
end

function CompanionClient:dispose(options)
  self:close(options)
  self.credentials = nil
  self.crypto = nil
  self.host = nil
  self.port = nil
  self.transport = nil
  self.pending_commands = {}
  self.pending_responses = {}
  self.on_state = nil
  self.on_message = nil
  self.on_paired = nil
  self.on_pair_setup_m2 = nil
  self.on_connection_refused = nil
end

function CompanionClient:connect(host, port)
  self.host = host or self.host
  self.port = port or self.port
  assert(type(self.host) == "string" and self.host ~= "", "Apple TV address is required")

  if self.connected and self.transport then
    Log.debug("Companion TCP already connected")
    return self
  end
  if self.connecting then
    Log.debug("Companion TCP connect already in progress")
    return self
  end

  Log.debug("Companion TCP connect requested: host=" .. tostring(self.host) ..
    " port=" .. tostring(self.port))

  if self.transport and self.injected_transport then
    Log.debug("Companion TCP using injected transport")
    self:on_connected(self.transport)
    return self
  end
  if self.transport and not self.injected_transport then
    Log.debug("Companion TCP socket exists, waiting for connect callback")
    self.connecting = true
    return self
  end

  assert(has_c4() and C4.CreateTCPClient, "Control4 TCP client is not available")
  local client
  self.connecting = true
  client = C4:CreateTCPClient()
    :OnConnect(function(tcp_client)
      Log.debug("Companion TCP connected")
      self:on_connected(tcp_client)
      tcp_client:ReadUpTo(4096)
    end)
    :OnRead(function(tcp_client, data)
      if Log.is_debug() then
        Log.debug("Companion TCP read: bytes=" .. tostring(#(data or "")))
      end
      self:mark_rx()
      local ok, err = pcall(function() self:receive(data) end)
      if not ok then
        Log.error("Companion receive failed: " .. tostring(err))
        if tcp_client.Close then
          pcall(function() tcp_client:Close() end)
        elseif tcp_client.close then
          pcall(function() tcp_client:close() end)
        end
        self.transport = nil
        self:clear_runtime_state({ clear_pending_commands = false })
        self:set_state("ERROR: " .. tostring(err))
        return
      end
      tcp_client:ReadUpTo(4096)
    end)
    :OnDisconnect(function(_, err_code, err_msg)
      Log.debug("Companion TCP disconnected: code=" .. tostring(err_code) ..
        " message=" .. tostring(err_msg))
      self.transport = nil
      self:clear_runtime_state({ clear_pending_commands = false })
      self:set_state((err_code and err_code ~= 0) and ("DISCONNECTED: " .. tostring(err_msg)) or "DISCONNECTED")
    end)
    :OnError(function(_, err_code, err_msg)
      Refused.note_error(self, "Companion", err_code, err_msg)
      self.transport = nil
      self:clear_runtime_state({ clear_pending_commands = false })
      self:set_state("ERROR: " .. tostring(err_code) .. " " .. tostring(err_msg))
      if Refused.matches(err_code) and self.on_connection_refused then
        self.on_connection_refused(self, err_code, err_msg)
      end
    end)
    :Connect(self.host, self.port)

  self.transport = client
  return self
end

function CompanionClient:on_connected(transport)
  self.transport = transport
  self.connecting = false
  self.connected = true
  Refused.note_connected(self, "Companion")
  self._port_rediscover_attempted = false
  self.last_rx_ms = nil
  self.last_tx_ms = nil
  self:set_state("CONNECTED")
  Log.debug("Companion TCP ready: credentials_present=" .. tostring(self.credentials ~= nil))
  if self.credentials then
    self:start_pair_verify()
  elseif self.pending_pair_setup then
    self.pending_pair_setup = false
    self:start_pair_setup()
  end
end

function CompanionClient:start_pair_verify()
  assert(self.credentials, "Companion credentials are required")
  self.verifier = PairVerify.new(self.credentials, self.crypto)
  local frame = self.verifier:start()
  self:set_state("PAIR_VERIFY_STARTED")
  self:send_raw(frame)
  return frame
end

function CompanionClient:enable_session(keys)
  self.session = CompanionSession.new(keys.output_key, keys.input_key, self.crypto)
  self:set_state("READY")
  self:start_companion_services()
end

function CompanionClient:system_info_content()
  return {
    _bf = 0,
    _cf = 512,
    _clFl = 128,
    _i = "Control4",
    _idsID = self.credentials and self.credentials.client_id or "",
    _pubID = "Control4",
    _sf = 256,
    _sv = Driver.version(),
    model = "Control4",
    name = "Control4",
  }
end

function CompanionClient:send_system_info()
  return self:send_opack("_systemInfo", self:system_info_content(), 2, function()
    self:send_next_startup_step()
  end)
end

-- Companion has no protocol-level ping. _systemInfo is the cheapest request the
-- Apple TV answers and is a pure announcement, so repeating it changes nothing.
function CompanionClient:send_keepalive()
  if not self:is_ready_for_commands() then return false end
  self.keepalive_sent_at_ms = self:now_ms()
  local ok, err = pcall(function()
    -- on_error so a rejected probe does not put the session into ERROR; any
    -- response at all already proves the Apple TV is alive.
    self:send_opack("_systemInfo", self:system_info_content(), 2, nil, function(message)
      Log.debug("Companion keepalive rejected: " .. tostring(message and message._em))
    end)
  end)
  if not ok then
    -- Leave keepalive_sent_at_ms set; the next tick tears down on the
    -- unanswered probe.
    Log.debug("Companion keepalive send failed: " .. tostring(err))
    return false
  end
  Log.debug("Companion keepalive sent")
  return true
end

function CompanionClient:start_touch()
  return self:send_opack("_touchStart", {
    _height = 1000,
    _tFl = 0,
    _width = 1000,
  }, 2, function()
    self:send_next_startup_step()
  end)
end

function CompanionClient:start_companion_services()
  if self.startup_in_progress or self.startup_steps then
    Log.debug("Companion startup already in progress")
    return
  end
  if self.state == "SESSION_ACTIVE" then
    Log.debug("Companion startup skipped: session already active")
    self:on_ready_for_commands()
    return
  end
  self.startup_in_progress = true
  self.post_session_started = false
  self.startup_steps = {
    function() self:send_system_info() end,
    function() self:start_touch() end,
    function() self:start_session() end,
    function() self:start_tv_remote_control_session() end,
    function() self:start_text_input() end,
    function() self:subscribe_initial_events() end,
  }
  self.startup_index = 0
  self:send_next_startup_step()
end

function CompanionClient:send_next_startup_step()
  if not self.startup_steps then return end
  self.startup_index = self.startup_index + 1
  local step = self.startup_steps[self.startup_index]
  if step then
    step()
    return
  end
  self.startup_steps = nil
  self.startup_index = 0
  self.startup_in_progress = false
  self:on_ready_for_commands()
end

function CompanionClient:on_ready_for_commands()
  self:flush_pending_commands()
  if C4Driver and C4Driver.flush_deferred_launch then
    C4Driver.flush_deferred_launch()
  end
  if C4Driver and C4Driver.flush_menu_tap_on_select then
    C4Driver.flush_menu_tap_on_select()
  end
end

function CompanionClient:start_session()
  local random_bytes = optional_crypto_method(self.crypto, "random_bytes") or OpenSSLCrypto.random_bytes
  local sid_bytes = random_bytes(4)
  assert(type(sid_bytes) == "string" and #sid_bytes == 4, "session SID random source returned wrong length")
  self.session_local_sid = sid_bytes:byte(1) +
    sid_bytes:byte(2) * 0x100 +
    sid_bytes:byte(3) * 0x10000 +
    sid_bytes:byte(4) * 0x1000000
  local content = {
    _srvT = "com.apple.tvremoteservices",
    _sid = self.session_local_sid,
  }
  local request = Companion.build_request("_sessionStart", content, 2)
  self.session_start_xid = request._x
  self:set_state("SESSION_STARTING")
  self:send_opack("_sessionStart", content, 2, function(message)
    if type(message._c) ~= "table" then
      error("_sessionStart response missing content")
    end
    self.session_remote_sid = message._c._sid
    self.session_start_xid = nil
    self:set_state("SESSION_ACTIVE")
    self.session_active_since_ms = self:now_ms()
    Companion.session_generation = (Companion.session_generation or 0) + 1
    Log.debug("Companion session active, remote_sid=" .. tostring(self.session_remote_sid) ..
      " generation=" .. tostring(Companion.session_generation))
    self:send_next_startup_step()
  end, nil, request)
  return request
end

function CompanionClient:finish_tv_remote_control_session(xid, reason)
  if self.tv_rc_session_xid ~= xid then
    return
  end
  self.tv_rc_session_xid = nil
  if C4Driver and C4Driver.cancel_timer then
    C4Driver.cancel_timer("AppleTV_tv_rc_session_start_timeout")
  end
  if reason and reason ~= "" then
    Log.debug("Companion TV RC session continuing: " .. tostring(reason))
  end
  self:flush_pending_commands({ priority_only = true })
  self:send_next_startup_step()
end

function CompanionClient:start_tv_remote_control_session()
  local content = {
    ProtocolVersionKey = "1.2",
  }
  local request = Companion.build_request("TVRCSessionStart", content, 2)
  self.tv_rc_session_xid = request._x
  self:send_opack("TVRCSessionStart", content, 2, function(message)
    Log.debug("Companion TV RC session started")
    self:finish_tv_remote_control_session(message._x or request._x, "response")
  end, function(message)
    Log.debug("Companion TV RC session start failed; continuing startup")
    self:finish_tv_remote_control_session(message._x or request._x, "error")
  end, request)

  if has_c4() and type(SetTimer) == "function" then
    if C4Driver and C4Driver.cancel_timer then
      C4Driver.cancel_timer("AppleTV_tv_rc_session_start_timeout")
    end
    local ok, err = pcall(SetTimer, "AppleTV_tv_rc_session_start_timeout", 1500, function()
      self:finish_tv_remote_control_session(request._x, "timeout")
    end)
    if not ok then
      Log.debug("Companion TV RC session fallback timer unavailable: " .. tostring(err))
    end
  end
end

function CompanionClient:start_text_input()
  if self.post_session_started then return end
  self.post_session_started = true
  self:send_opack("_tiStart", {}, 2, function()
    self:send_next_startup_step()
  end)
end

function CompanionClient:subscribe_initial_events()
  for _, event in ipairs({ "_iMC", "SystemStatus", "TVSystemStatus" }) do
    self:send_opack("_interest", { _regEvents = OPACK.array({ event }) }, 1)
  end
  -- Newer tvOS may refuse this; the events above still report the next change.
  self:send_opack("FetchAttentionState", {}, 2, nil, function(message)
    Log.debug("FetchAttentionState refused: " .. tostring(message._em))
  end)
  self:send_next_startup_step()
end

function CompanionClient:receive(data)
  self:mark_rx()
  self.buffer = self.buffer .. (data or "")
  if Log.is_debug() then
    Log.debug("Companion receive buffered: buffer_len=" .. tostring(#self.buffer) ..
      " encrypted_session=" .. tostring(self.session ~= nil))
  end
  while true do
    -- Both decoders read the same 4-byte header, so one check covers both.
    local oversized = CompanionFrame.oversized_frame_error(self.buffer,
      Companion.max_frame_bytes, "Companion receive")
    if oversized then
      self.buffer = ""
      error(oversized)
    end
    local frame
    if self.session then
      frame, self.buffer = self.session:try_decode(self.buffer)
    else
      frame, self.buffer = CompanionFrame.try_decode(self.buffer)
    end
    if not frame then
      -- Unreachable given the header check above; here so a framing bug
      -- degrades to a reconnect instead of unbounded memory.
      enforce_buffer_limit(self, "buffer", Companion.max_frame_bytes, "Companion receive buffer")
      if Log.is_debug() then
        Log.debug("Companion receive waiting for complete frame: buffer_len=" .. tostring(#self.buffer))
      end
      return
    end
    if Log.is_debug() then
      Log.debug("Companion receive frame: type=" .. CompanionFrame.name(frame.frame_type) ..
        " payload_len=" .. tostring(#(frame.payload or "")) ..
        " remaining_buffer=" .. tostring(#self.buffer))
    end
    self:handle_frame(frame)
  end
end

function CompanionClient:handle_frame(frame)
  if self.verifier and self.state == "PAIR_VERIFY_STARTED" and frame.frame_type == CompanionFrame.PV_NEXT then
    Log.debug("Pair-Verify M2 received: finishing Pair-Verify")
    local next_frame, keys = self.verifier:finish(frame)
    self:send_raw(next_frame)
    self.pending_pair_verify_keys = keys
    self:set_state("PAIR_VERIFY_M3_SENT")
    return
  end

  if self.verifier and self.state == "PAIR_VERIFY_M3_SENT" and frame.frame_type == CompanionFrame.PV_NEXT then
    Log.debug("Pair-Verify M4 received: enabling encrypted session")
    local keys = assert(self.pending_pair_verify_keys, "missing Pair-Verify session keys")
    self.pending_pair_verify_keys = nil
    self.verifier = nil
    self:enable_session(keys)
    return
  end

  -- Pair-Setup M2 response (Apple TV sends salt + server public key)
  if self.pair_setup and self.state == "PAIR_SETUP_M1_SENT"
     and (frame.frame_type == CompanionFrame.PS_START or frame.frame_type == CompanionFrame.PS_NEXT)
  then
    local salt, B_bytes = self.pair_setup:handle_m2(frame)
    if self.on_pair_setup_m2 then self.on_pair_setup_m2(salt, B_bytes) end
    self:set_state("PAIR_SETUP_AWAITING_PIN")
    return
  end

  -- Pair-Setup M4 response (Apple TV proves it knows the verifier)
  if self.pair_setup and self.state == "PAIR_SETUP_M3_SENT"
     and frame.frame_type == CompanionFrame.PS_NEXT
  then
    local ok, err = pcall(function() self.pair_setup:handle_m4(frame) end)
    if not ok then
      Log.error("Pair-Setup M4 failed: " .. tostring(err))
      self:set_state("PAIR_SETUP_FAILED: " .. tostring(err))
      return
    end
    local m5_ok, m5_frame = pcall(function() return self.pair_setup:compute_m5() end)
    if not m5_ok then
      Log.error("Pair-Setup M5 compute failed: " .. tostring(m5_frame))
      self:set_state("PAIR_SETUP_FAILED: " .. tostring(m5_frame))
      return
    end
    self:send_raw(m5_frame)
    self:set_state("PAIR_SETUP_M5_SENT")
    return
  end

  -- Pair-Setup M6 response (Apple TV sends its identity)
  if self.pair_setup and self.state == "PAIR_SETUP_M5_SENT"
     and frame.frame_type == CompanionFrame.PS_NEXT
  then
    local ok, result = pcall(function() return self.pair_setup:handle_m6(frame) end)
    if not ok then
      Log.error("Pair-Setup M6 failed: " .. tostring(result))
      self:set_state("PAIR_SETUP_FAILED: " .. tostring(result))
      return
    end
    self.credentials = result
    if self.on_paired then self.on_paired(result) end
    self:set_state("PAIR_SETUP_COMPLETE")
    Log.debug("Pair-Setup complete: credentials available")
    return
  end

  if frame.frame_type == CompanionFrame.U_OPACK or frame.frame_type == CompanionFrame.E_OPACK then
    local message = OPACK.decode(frame.payload)
    if Log.is_debug() then
      Log.debug("Companion OPACK message: id=" .. tostring(message._i) ..
        " type=" .. tostring(message._t) ..
        " xid=" .. tostring(message._x))
    end

    if message._t == 3 and message._x ~= nil then
      local pending = self.pending_responses[message._x]
      if pending then
        self.pending_responses[message._x] = nil
        if message._i == nil then
          message._i = pending.identifier
        end
        if message._em ~= nil then
          local err = "Companion command failed: " .. tostring(message._em)
          Log.error(err)
          if pending.on_error then pending.on_error(message) end
          if not pending.on_error then self:set_state("ERROR: " .. err) end
        elseif pending.on_response then
          pending.on_response(message)
        end
      else
        Log.debug("Companion response without pending request: xid=" .. tostring(message._x))
      end
    end

    if self.on_message then
      self.on_message(message)
    end
    return
  end

  Log.debug("unhandled Companion frame type " .. tostring(frame.frame_type))
end

function CompanionClient:start_pair_setup()
  Log.debug("Pair-Setup start requested")
  self.pair_setup = PairSetup.new(self.crypto)
  local frame = self.pair_setup:start()
  self:set_state("PAIR_SETUP_M1_SENT")
  self:send_raw(frame)
  return frame
end

function CompanionClient:request_pair_setup()
  if self.state == "CONNECTED" then
    return self:start_pair_setup()
  end
  Log.debug("Pair-Setup queued until TCP connected")
  self.pending_pair_setup = true
  return nil
end

function CompanionClient:pair_setup_submit_pin(pin)
  assert(self.state == "PAIR_SETUP_AWAITING_PIN",
    "not awaiting PIN, state is " .. tostring(self.state))
  Log.debug("Pair-Setup PIN submitted: computing M3")
  local ok, m3_frame = pcall(function() return self.pair_setup:compute_m3(pin) end)
  if not ok then
    Log.error("Pair-Setup M3 compute failed: " .. tostring(m3_frame))
    self:set_state("PAIR_SETUP_FAILED: " .. tostring(m3_frame))
    error(m3_frame)
  end
  self:set_state("PAIR_SETUP_M3_SENT")
  self:send_raw(m3_frame)
  return m3_frame
end

function CompanionClient:send_opack(identifier, content, message_type, on_response, on_error, request)
  request = request or Companion.build_request(identifier, content, message_type)
  self:cleanup_pending_responses()
  local payload = Companion.encode_request_payload(request)
  local frame = self.session and self.session:encode_frame(CompanionFrame.E_OPACK, payload) or CompanionFrame.encode(CompanionFrame.E_OPACK, payload)
  if request._t == 2 then
    self.pending_responses[request._x] = {
      identifier = identifier,
      on_response = on_response,
      on_error = on_error,
      created_at_ms = self:now_ms(),
    }
  end
  self:send_raw(frame)
  return request, frame
end

function CompanionClient:cleanup_pending_responses(now_ms)
  now_ms = now_ms or self:now_ms()
  local timeout_ms = tonumber(self.response_timeout_ms) or 0
  if timeout_ms <= 0 then
    return 0
  end
  local expired = 0
  for xid, pending in pairs(self.pending_responses or {}) do
    local created_at = pending and pending.created_at_ms or now_ms
    if now_ms - created_at > timeout_ms then
      self.pending_responses[xid] = nil
      expired = expired + 1
      Log.debug("Companion pending response expired: xid=" .. tostring(xid) ..
        " identifier=" .. tostring(pending and pending.identifier))
    end
  end
  return expired
end

function CompanionClient:is_ready_for_commands()
  return self.state == "SESSION_ACTIVE" and self.session ~= nil
end

function CompanionClient:state_code()
  local state = tostring(self.state or "")
  return state:match("^([^:]+)") or state
end

function CompanionClient:needs_reconnect()
  local state = self:state_code()
  return state == "DISCONNECTED" or state == "ERROR"
end

function CompanionClient:queue_pending_command(item)
  self.pending_commands = self.pending_commands or {}
  if item.identifier == "_hidC" and type(item.content) == "table" then
    local hid_command = item.content._hidC
    local hid_state = item.content._hBtS
    if hid_command ~= nil and hid_state ~= nil then
      local removed = 0
      for i = #self.pending_commands, 1, -1 do
        local queued = self.pending_commands[i]
        local queued_content = queued and queued.content
        if queued and queued.identifier == "_hidC"
           and type(queued_content) == "table"
           and queued_content._hidC == hid_command
           and (queued_content._hBtS == hid_state or hid_state == 1)
        then
          table.remove(self.pending_commands, i)
          removed = removed + 1
        end
      end
      if removed > 0 then
        Log.debug("coalesced queued HID command: hid=" .. tostring(hid_command) ..
          " state=" .. tostring(hid_state) .. " removed=" .. tostring(removed))
      end
    end
  end
  self.pending_commands[#self.pending_commands + 1] = item
  local max = tonumber(Companion.pending_commands_max) or 0
  while max > 0 and #self.pending_commands > max do
    local dropped = table.remove(self.pending_commands, 1)
    Log.debug("dropped queued Companion request due to queue cap: " ..
      tostring(dropped and dropped.identifier or "unknown"))
  end
end

function CompanionClient:send_or_queue_opack(identifier, content, message_type, options)
  options = options or {}
  local request = Companion.build_request(identifier, content, message_type)
  Companion.record_sent_message(request)
  if self:is_ready_for_commands() then
    return self:send_opack(identifier, content, message_type, options.on_response, options.on_error, request)
  end
  if options.no_queue then
    -- Point-in-time: replaying this after a later reconnect could clobber
    -- whatever the user has since put on screen. Let the caller's retry decide.
    Log.debug("Companion request not queued (point-in-time): " .. tostring(identifier) ..
      "; session not ready")
    if self:needs_reconnect() and not self.connecting then
      self:connect()
    end
    return request, nil
  end
  Log.debug("queued Companion request until session active: " .. tostring(identifier))
  self:queue_pending_command({
    identifier = identifier,
    content = content,
    message_type = message_type,
    request = request,
    priority = options.priority == true,
  })
  if self:needs_reconnect() and not self.connecting then
    self:connect()
  end
  return request, nil
end

function CompanionClient:flush_pending_commands(options)
  options = options or {}
  if not self:is_ready_for_commands() then
    return
  end
  if #self.pending_commands == 0 then
    return
  end
  local queued = {}
  if options.priority_only then
    local remaining = {}
    for _, item in ipairs(self.pending_commands) do
      if item.priority then
        queued[#queued + 1] = item
      else
        remaining[#remaining + 1] = item
      end
    end
    self.pending_commands = remaining
  else
    queued = self.pending_commands
    self.pending_commands = {}
  end
  if #queued == 0 then
    return
  end
  Log.debug("flushing queued Companion requests: count=" .. tostring(#queued))
  for _, item in ipairs(queued) do
    self:send_opack(item.identifier, item.content, item.message_type, nil, nil, item.request)
  end
end

function CompanionClient:launch_app(bundle_id_or_url)
  assert(type(bundle_id_or_url) == "string" and bundle_id_or_url ~= "", "bundle id or URL required")
  local key = string.match(bundle_id_or_url, "^[%a][%w+.-]*:") and "_urlS" or "_bundleID"
  return self:send_or_queue_opack("_launchApp", { [key] = bundle_id_or_url }, 2)
end

function CompanionClient:fetch_apps()
  return self:send_or_queue_opack("FetchLaunchableApplicationsEvent", {}, 2)
end

C4MiniApps = {
  PASSTHROUGH_PROXY = 5001,
  SWITCHER_PROXY = 5002,
  USES_DEDICATED_SWITCHER = true,
  MINIAPP_BINDING_START = 3101,
  MINIAPP_BINDING_END = 3125,
  MINIAPP_TYPE = "UM_APPLETV",
  aliases = {
    ["abC iView"] = "au.net.abc.ABCiView",
    ["amazon prime video"] = "com.amazon.aiv.AIVApp",
    ["apple tv"] = "com.apple.TVWatchList",
    ["apple tv+"] = "com.apple.TVWatchList",
    ["directv"] = "com.att.tv",
    ["disney plus"] = "com.disney.disneyplus",
    ["disney+"] = "com.disney.disneyplus",
    ["hbo max"] = "com.wbd.stream",
    ["hulu"] = "com.hulu.plus",
    ["max"] = "com.wbd.stream",
    ["pandora"] = "com.pandora",
    ["peacock"] = "com.peacocktv.peacock",
    ["peacock tv"] = "com.peacocktv.peacock",
    ["prime video"] = "com.amazon.aiv.AIVApp",
    ["tenplay"] = "com.networkten.epg",
    ["youtube"] = "com.google.ios.youtube",
  },
  bindings = {},
  pending_retry = nil,
  launch_debounce_ms = 1000,
  native_handoff_timer = "AppleTV_native_driver_handoff",
  native_handoff_delay_ms = 750,
  handoff_verify_delay_ms = 1000,
  active_handoff_timers = {},
  after_launch_property = "After Mini App Launch",
  native_driver_property = "Native Apple TV Driver",
  after_launch_return = "Return To This Driver",
  after_launch_native = "Select Native Apple TV Driver",
  native_driver_not_selected = "Not Selected",
  last_launch_id = nil,
  last_launch_at_ms = nil,
  power_off_debounce_ms = 1000,
  last_power_off_hid = nil,
  last_power_off_at_ms = nil,
  button_defaults = {
    MENU = "Home",
    GUIDE = "Menu",
    INFO = "Home",
    CANCEL = "Menu",
    OFF = "Do Nothing",
    RED = "Do Nothing",
    GREEN = "Do Nothing",
    YELLOW = "Do Nothing",
    BLUE = "Do Nothing",
  },
  button_properties = {
    OFF = "On Power Off",
    RED = "Red Button",
    GREEN = "Green Button",
    YELLOW = "Yellow Button",
    BLUE = "Blue Button",
  },
  room_ids = {},
  room_sources = {},
}

function C4MiniApps.is_binding(binding_id)
  return binding_id >= C4MiniApps.MINIAPP_BINDING_START and binding_id <= C4MiniApps.MINIAPP_BINDING_END
end

function C4MiniApps.register_binding(binding_id, service)
  assert(C4MiniApps.is_binding(binding_id), "binding is outside mini app range")
  assert(type(service) == "table", "service must be a table")
  assert(type(service.service_id) == "string", "service.service_id is required")
  C4MiniApps.bindings[binding_id] = service
end

function C4MiniApps.resolve(binding_id, params)
  local bound = C4MiniApps.bindings[binding_id]
  if bound then
    return bound
  end

  if params then
    local service_id = params.SERVICE_ID or params.service_id or params.APP_ID or params.app_id
    local name = params.APP_NAME or params.app_name or params.NAME or params.name
    if service_id or name then
      return {
        service_id = service_id,
        name = name,
      }
    end
  end

  return nil
end

function C4MiniApps.alias_for(name)
  local normalized = Companion.normalize_app_name(name)
  if normalized == "" then return nil end
  for alias, bundle_id in pairs(C4MiniApps.aliases or {}) do
    if Companion.normalize_app_name(alias) == normalized then
      return bundle_id, alias
    end
  end
  if #normalized >= 4 then
    local best_match, best_alias, best_score, tied
    for alias, bundle_id in pairs(C4MiniApps.aliases or {}) do
      local score = Companion.fuzzy_match_score(normalized, Companion.normalize_app_name(alias))
      if score then
        if not best_score or score > best_score then
          best_match, best_alias, best_score, tied = bundle_id, alias, score, false
        elseif score == best_score and bundle_id ~= best_match then
          tied = true
        end
      end
    end
    if tied then
      return nil, nil, "multiple aliases match " .. tostring(name)
    end
    return best_match, best_alias
  end
  return nil
end

function C4MiniApps.exact_alias_for(name)
  local normalized = Companion.normalize_app_name(name)
  if normalized == "" then return nil end
  for alias, bundle_id in pairs(C4MiniApps.aliases or {}) do
    if Companion.normalize_app_name(alias) == normalized then
      return bundle_id, alias
    end
  end
  return nil
end

function C4MiniApps.resolve_launch_id(service)
  service = service or {}
  local service_id = service.service_id
  local name = service.name

  if Companion.looks_like_launch_identifier(service_id) then
    Log.debug("mini app provided launch id " .. tostring(service_id))
    return service_id
  end
  if Companion.looks_like_launch_identifier(name) then
    Log.debug("mini app provided launch id in name " .. tostring(name))
    return name
  end

  if service_id and service_id ~= "" and (not name or name == "") then
    name = service_id
    Log.debug("mini app service id appears to be app name: " .. tostring(service_id))
  end

  local bundle_candidates, name_candidates = C4MiniApps.split_service_ids(service.service_ids)
  local preferred_bundle_id = C4MiniApps.exact_alias_for(name)

  for _, candidate in ipairs(bundle_candidates) do
    local bundle_id = Companion.find_app_by_bundle_id(candidate)
    if bundle_id then
      Log.debug("mini app resolved from platform bundle id: " .. tostring(candidate) ..
        " -> " .. tostring(bundle_id))
      return bundle_id
    end
  end

  local exact_candidates = {}
  if name and name ~= "" then
    exact_candidates[1] = name
  end
  for _, candidate in ipairs(name_candidates) do
    exact_candidates[#exact_candidates + 1] = candidate
  end
  for _, candidate in ipairs(exact_candidates) do
    local exact_id = Companion.find_app_by_exact_name(candidate,
      candidate == name and preferred_bundle_id or nil)
    if exact_id then
      Log.debug("mini app resolved from app list: " .. tostring(candidate) ..
        " -> " .. tostring(exact_id))
      return exact_id
    end
  end

  local dynamic_id = Companion.find_app_by_name(name, preferred_bundle_id)
  if dynamic_id then
    Log.debug("mini app resolved from app list: " .. tostring(name) .. " -> " .. tostring(dynamic_id))
    return dynamic_id
  end

  for _, candidate in ipairs(name_candidates) do
    local platform_id = Companion.find_app_by_name(candidate)
    if platform_id then
      Log.debug("mini app resolved from platform name: " .. tostring(candidate) ..
        " -> " .. tostring(platform_id))
      return platform_id
    end
  end

  local alias_id, alias_name, alias_err = C4MiniApps.alias_for(name)
  if alias_id then
    Log.debug("mini app resolved from alias: " .. tostring(name) ..
      " -> " .. tostring(alias_name) .. " -> " .. tostring(alias_id))
    return alias_id
  end
  if alias_err then
    Log.error("mini app alias match failed: " .. tostring(alias_err))
  end

  return nil
end

function C4MiniApps.queue_retry(service, app_proxy_id)
  if not service or service._retried then
    return false
  end
  C4MiniApps.pending_retry = {
    service = {
      service_id = service.service_id,
      name = service.name,
      _retried = true,
    },
    app_proxy_id = app_proxy_id,
  }
  Log.debug("mini app unresolved; refreshing app list before retry: " ..
    tostring(service.name or service.service_id or "unknown"))
  if C4Driver and C4Driver.refresh_app_list then
    C4Driver.refresh_app_list()
    return true
  end
  return false
end

function C4MiniApps.now_ms()
  if C4Driver and C4Driver.now_ms then
    return C4Driver.now_ms()
  end
  return clock_ms()
end

function C4MiniApps.is_duplicate_launch(launch_id)
  local now = C4MiniApps.now_ms()
  local last_at = C4MiniApps.last_launch_at_ms
  if C4MiniApps.last_launch_id == launch_id and last_at and
     (now - last_at) >= 0 and (now - last_at) < C4MiniApps.launch_debounce_ms
  then
    Log.debug("mini app duplicate launch suppressed " .. tostring(launch_id))
    return true
  end
  C4MiniApps.last_launch_id = launch_id
  C4MiniApps.last_launch_at_ms = now
  return false
end

function C4MiniApps.is_duplicate_power_off_action(hid)
  local now = C4MiniApps.now_ms()
  local last_at = C4MiniApps.last_power_off_at_ms
  if C4MiniApps.last_power_off_hid == hid and last_at and
     (now - last_at) >= 0 and (now - last_at) < C4MiniApps.power_off_debounce_ms
  then
    Log.debug("power-off duplicate action suppressed: " .. tostring(hid))
    return true
  end
  C4MiniApps.last_power_off_hid = hid
  C4MiniApps.last_power_off_at_ms = now
  return false
end

function C4MiniApps.native_driver_row(device_id, name)
  return tostring(name or ("Device " .. tostring(device_id))) .. " [" .. tostring(device_id) .. "]"
end

function C4MiniApps.parse_native_driver_selection(value)
  local text = tostring(value or "")
  if text == "" or text == C4MiniApps.native_driver_not_selected then
    return nil
  end
  local bracketed = text:match("%[(%d+)%]%s*$")
  return tonumber(bracketed or text)
end

function C4MiniApps.device_info_value(info, ...)
  if type(info) ~= "table" then
    return nil
  end
  for i = 1, select("#", ...) do
    local key = select(i, ...)
    local value = info[key]
    if value ~= nil and tostring(value) ~= "" then
      return value
    end
  end
  return nil
end

function C4MiniApps.same_device_id(left, right)
  local left_num = tonumber(left)
  local right_num = tonumber(right)
  if left_num and right_num then
    return left_num == right_num
  end
  return tostring(left) == tostring(right)
end

function C4MiniApps.device_display_name(device_id, info, fallback)
  local name = C4MiniApps.device_info_value(info, "name", "deviceName", "displayName", "device_display_name")
  if name then
    return tostring(name)
  end
  if has_c4() and C4.GetDeviceDisplayName then
    local ok, value = pcall(function() return C4:GetDeviceDisplayName(device_id) end)
    if ok and value and tostring(value) ~= "" then
      return tostring(value)
    end
  end
  return tostring(fallback or ("Device " .. tostring(device_id)))
end

function C4MiniApps.device_driver_filename(info)
  return tostring(C4MiniApps.device_info_value(info,
    "driverFileName", "driver_filename", "driverFilename", "filename", "fileName", "c4i", "driver") or "")
end

function C4MiniApps.normalized_driver_filename(filename)
  local text = tostring(filename or ""):gsub("\\", "/")
  local basename = text:match("([^/]+)$") or text
  return basename:lower()
end

function C4MiniApps.is_native_apple_tv_candidate(device_id, info, name)
  local own_id = has_c4() and C4.GetDeviceID and tonumber(C4:GetDeviceID()) or nil
  if own_id and tonumber(device_id) == own_id then
    return false
  end

  local driver_file = C4MiniApps.device_driver_filename(info)
  local driver_lower = C4MiniApps.normalized_driver_filename(driver_file)
  if driver_lower == "" then
    if tostring(name or ""):lower():find("apple", 1, true) then
      Log.debug("native Apple TV candidate skipped: no driver filename id=" ..
        tostring(device_id) .. " name=" .. tostring(name))
    end
    return false
  end
  if driver_lower:find("control4_apple_tv", 1, true) or driver_lower:find("app switcher", 1, true) then
    return false
  end
  return driver_lower == "appletv.c4z"
end

function C4MiniApps.refresh_native_apple_tv_drivers()
  local items = { C4MiniApps.native_driver_not_selected }
  if not (has_c4() and C4.GetDevices) then
    C4Driver.update_property_list(C4MiniApps.native_driver_property, items)
    Log.debug("native Apple TV driver list refresh skipped: C4.GetDevices unavailable")
    return items
  end

  local ok, devices = pcall(function() return C4:GetDevices({}) end)
  if not ok or type(devices) ~= "table" then
    C4Driver.update_property_list(C4MiniApps.native_driver_property, items)
    Log.error("native Apple TV driver list refresh failed: " .. tostring(devices))
    return items
  end

  local rows = {}
  for key, info in pairs(devices) do
    local device_id = tonumber(C4MiniApps.device_info_value(info, "id", "deviceId", "idDevice") or key)
    if device_id then
      local name = C4MiniApps.device_display_name(device_id, info, info)
      if C4MiniApps.is_native_apple_tv_candidate(device_id, info, name) then
        rows[#rows + 1] = {
          id = device_id,
          name = name,
          driver_file = C4MiniApps.device_driver_filename(info),
        }
      end
    end
  end

  table.sort(rows, function(a, b)
    return tostring(a.name):lower() < tostring(b.name):lower()
  end)

  for _, row in ipairs(rows) do
    items[#items + 1] = C4MiniApps.native_driver_row(row.id, row.name)
    Log.debug("native Apple TV driver candidate: id=" .. tostring(row.id) ..
      " name=" .. tostring(row.name) ..
      " driver=" .. tostring(row.driver_file))
  end

  C4Driver.update_property_list(C4MiniApps.native_driver_property, items)
  local selected = Properties and Properties[C4MiniApps.native_driver_property] or ""
  local selected_ok = selected == "" or selected == C4MiniApps.native_driver_not_selected
  for _, item in ipairs(items) do
    if selected == item then
      selected_ok = true
      break
    end
  end
  if not selected_ok then
    C4Driver.update_property(C4MiniApps.native_driver_property, C4MiniApps.native_driver_not_selected)
    Log.debug("native Apple TV driver selection reset; previous value no longer valid: " .. tostring(selected))
  end
  Log.debug("native Apple TV driver list refreshed: count=" .. tostring(#items - 1))
  return items
end

function C4MiniApps.select_native_apple_tv_after_launch(app_proxy_id)
  if not (has_c4() and C4.SendToDevice) then
    return false
  end
  if not app_proxy_id then
    Log.debug("mini app native handoff skipped: no app proxy id")
    return false
  end

  local selected = Properties and Properties[C4MiniApps.native_driver_property] or ""
  local native_device_id = C4MiniApps.parse_native_driver_selection(selected)
  if not native_device_id then
    Log.debug("mini app native handoff skipped: no native Apple TV driver selected")
    return false
  end
  local proxy_device_id = C4MiniApps.resolve_selectable_device_id(native_device_id)
  local passthrough_proxy_device_id = C4MiniApps.resolve_own_passthrough_device_id()
  -- Scoped by app proxy rather than room: the rooms are not known yet, and two
  -- Mini App launches in flight at once arrive on different app proxies.
  local timer_name = C4MiniApps.native_handoff_timer .. "_" .. tostring(app_proxy_id)

  -- Usually empty: CURRENT_SELECTED_DEVICE lags this dispatch by ~50ms, so the
  -- real matching happens when the timer fires. This only carries the tolerance
  -- for a room that moves to our own passthrough proxy meanwhile.
  local rooms_at_launch = {}
  for room_id, device_id in pairs(C4MiniApps.room_sources or {}) do
    if C4MiniApps.same_device_id(device_id, app_proxy_id) then
      rooms_at_launch[room_id] = true
    end
  end

  local function reselect()
    C4MiniApps.active_handoff_timers[timer_name] = nil

    local target_rooms = {}
    for room_id, device_id in pairs(C4MiniApps.room_sources or {}) do
      if C4MiniApps.same_device_id(device_id, app_proxy_id) then
        target_rooms[#target_rooms + 1] = room_id
      elseif rooms_at_launch[room_id] and passthrough_proxy_device_id and
             C4MiniApps.same_device_id(device_id, passthrough_proxy_device_id)
      then
        target_rooms[#target_rooms + 1] = room_id
      end
    end
    if #target_rooms == 0 then
      Log.debug("mini app native handoff skipped: no room selected on app proxy " ..
        tostring(app_proxy_id))
      return false
    end

    -- The room reports the media proxy as its selected device; the driver id is
    -- the fallback for installs where the proxy lookup found nothing.
    local target_device_id = proxy_device_id or native_device_id
    for _, room_id in ipairs(target_rooms) do
      Log.debug("mini app native handoff selecting device " .. tostring(target_device_id) ..
        " in room " .. tostring(room_id) ..
        " nativeDriver=" .. tostring(native_device_id))
      C4:SendToDevice(room_id, "SELECT_VIDEO_DEVICE", {
        deviceid = target_device_id,
        DEVICE_ID = target_device_id,
      })
      C4MiniApps.verify_native_handoff(room_id, native_device_id, proxy_device_id)
    end
    return true
  end

  if has_c4() and type(SetTimer) == "function" then
    -- Returning false here would hand the launch to the return-to-this-driver
    -- path and lose the handoff to the variable lag.
    if C4MiniApps.active_handoff_timers[timer_name] then
      Log.debug("mini app native handoff already pending for app proxy " .. tostring(app_proxy_id))
      return true
    end
    C4MiniApps.active_handoff_timers[timer_name] = true
    SetTimer(timer_name, C4MiniApps.native_handoff_delay_ms, reselect)
    return true
  end
  return reselect()
end

function C4MiniApps.resolve_own_passthrough_device_id()
  if has_c4() and C4.GetBoundConsumerDevices and C4.GetDeviceID then
    local ok, consumers = pcall(function()
      return C4:GetBoundConsumerDevices(C4:GetDeviceID(), C4MiniApps.PASSTHROUGH_PROXY)
    end)
    if ok then
      local proxy_device_id = next(consumers or {})
      if proxy_device_id then
        return tonumber(proxy_device_id) or proxy_device_id
      end
    end
  end
  return nil
end

function C4MiniApps.resolve_selectable_device_id(driver_device_id)
  if has_c4() and C4.GetBoundConsumerDevices then
    local ok, consumers = pcall(function()
      return C4:GetBoundConsumerDevices(driver_device_id, C4MiniApps.PASSTHROUGH_PROXY)
    end)
    if ok then
      local proxy_device_id = next(consumers or {})
      if proxy_device_id then
        Log.debug("native Apple TV driver proxy resolved: driver=" ..
          tostring(driver_device_id) .. " proxy=" .. tostring(proxy_device_id))
        return tonumber(proxy_device_id) or proxy_device_id
      end
    else
      Log.debug("native Apple TV driver proxy lookup failed: driver=" ..
        tostring(driver_device_id) .. " err=" .. tostring(consumers))
    end
  end
  return driver_device_id
end

function C4MiniApps.verify_native_handoff(room_id, native_device_id, proxy_device_id)
  if not (has_c4() and C4.GetDeviceVariable) then
    return
  end

  local function verify()
    C4MiniApps.active_handoff_timers["AppleTV_verify_native_handoff_" .. tostring(room_id)] = nil
    local ok, value = pcall(function()
      return C4:GetDeviceVariable(room_id, 1000)
    end)
    local selected = ok and tonumber(value) or nil
    if C4MiniApps.same_device_id(selected, native_device_id) then
      Log.debug("mini app native handoff verified: room=" .. tostring(room_id) ..
        " selected=" .. tostring(selected))
      return
    end
    if proxy_device_id and C4MiniApps.same_device_id(selected, proxy_device_id) then
      Log.debug("mini app native handoff verified via proxy: room=" .. tostring(room_id) ..
        " selected=" .. tostring(selected) ..
        " nativeDriver=" .. tostring(native_device_id))
      return
    end
    if proxy_device_id and not C4MiniApps.same_device_id(proxy_device_id, native_device_id)
        and has_c4() and C4.SendToDevice
    then
      Log.debug("mini app native handoff falling back to driver " .. tostring(native_device_id) ..
        " in room " .. tostring(room_id) ..
        " nativeProxy=" .. tostring(proxy_device_id) ..
        " current=" .. tostring(value))
      C4:SendToDevice(room_id, "SELECT_VIDEO_DEVICE", {
        deviceid = native_device_id,
        DEVICE_ID = native_device_id,
      })
      C4MiniApps.verify_room_selection(room_id, native_device_id, "native handoff driver fallback")
      return
    end
    Log.error("mini app native handoff did not select expected device: room=" ..
      tostring(room_id) ..
      " expected=" .. tostring(native_device_id) ..
      " proxy=" .. tostring(proxy_device_id) ..
      " actual=" .. tostring(value))
  end

  if has_c4() and type(SetTimer) == "function" then
    local timer_name = "AppleTV_verify_native_handoff_" .. tostring(room_id)
    C4MiniApps.active_handoff_timers[timer_name] = true
    SetTimer(timer_name, C4MiniApps.handoff_verify_delay_ms, verify)
  else
    verify()
  end
end

function C4MiniApps.verify_room_selection(room_id, expected_device_id, reason)
  if not (has_c4() and C4.GetDeviceVariable) then
    return
  end

  local function verify()
    C4MiniApps.active_handoff_timers["AppleTV_verify_handoff_" .. tostring(room_id)] = nil
    local ok, value = pcall(function()
      return C4:GetDeviceVariable(room_id, 1000)
    end)
    local selected = ok and tonumber(value) or nil
    if selected == tonumber(expected_device_id) then
      Log.debug("mini app " .. tostring(reason or "handoff") ..
        " verified: room=" .. tostring(room_id) ..
        " selected=" .. tostring(selected))
    else
      Log.error("mini app " .. tostring(reason or "handoff") ..
        " did not select expected device: room=" .. tostring(room_id) ..
        " expected=" .. tostring(expected_device_id) ..
        " actual=" .. tostring(value))
    end
  end

  if has_c4() and type(SetTimer) == "function" then
    local timer_name = "AppleTV_verify_handoff_" .. tostring(room_id)
    C4MiniApps.active_handoff_timers[timer_name] = true
    SetTimer(timer_name, C4MiniApps.handoff_verify_delay_ms, verify)
  else
    verify()
  end
end

function C4MiniApps.after_launch_selection(app_proxy_id)
  if (Properties and Properties[C4MiniApps.after_launch_property] or C4MiniApps.after_launch_return) == C4MiniApps.after_launch_native then
    if C4MiniApps.select_native_apple_tv_after_launch(app_proxy_id) then
      return
    end
  end
  C4MiniApps.reselect_passthrough_if_needed(app_proxy_id)
end

function C4MiniApps.launch_service(service, app_proxy_id, options)
  options = options or {}
  local launch_id = C4MiniApps.resolve_launch_id(service)
  if launch_id then
    if C4MiniApps.is_duplicate_launch(launch_id) then
      C4MiniApps.after_launch_selection(app_proxy_id)
      return nil
    end
    Log.debug("launch mini app " .. launch_id)
    local request, frame = C4Driver.launch_app(launch_id)
    C4MiniApps.after_launch_selection(app_proxy_id)
    return request, frame
  end
  if C4MiniApps.queue_retry(service, app_proxy_id) then
    return nil
  end
  Log.error("mini app selected without a resolvable Apple TV app id: " ..
    tostring(service and (service.name or service.service_id) or "unknown"))
  return nil
end

function C4MiniApps.retry_pending_launch()
  local pending = C4MiniApps.pending_retry
  if not pending then
    return
  end
  C4MiniApps.pending_retry = nil
  Log.debug("retrying pending mini app launch after app list refresh")
  C4MiniApps.launch_service(pending.service, pending.app_proxy_id)
end

function C4MiniApps.get_relevant_universal_app_id(device_id, source)
  if not (has_c4() and C4.GetDeviceVariables) then
    return nil
  end

  local vars = C4:GetDeviceVariables(device_id)
  for _, var in pairs(vars or {}) do
    if var.name == source then
      return var.value
    end
  end

  if source ~= "APP_ID" then
    return C4MiniApps.get_relevant_universal_app_id(device_id, "APP_ID")
  end

  return nil
end

function C4MiniApps.resolve_bound_minidriver(input)
  if not (has_c4() and C4.GetDeviceID and C4.GetBoundConsumerDevices and C4.GetBoundProviderDevice) then
    return nil
  end

  local consumers = C4:GetBoundConsumerDevices(C4:GetDeviceID(), C4MiniApps.SWITCHER_PROXY) or {}
  local proxy_device_id = next(consumers)
  if not proxy_device_id then
    return nil
  end

  local app_proxy_id = C4:GetBoundProviderDevice(proxy_device_id, input)
  if not app_proxy_id then
    return nil
  end

  local app_device_id = C4:GetBoundProviderDevice(app_proxy_id, 5001)
  if not app_device_id then
    return nil
  end

  return {
    service_id = C4MiniApps.get_relevant_universal_app_id(app_device_id, C4MiniApps.MINIAPP_TYPE),
    name = C4MiniApps.get_relevant_universal_app_id(app_device_id, "APP_NAME"),
    service_ids = C4MiniApps.collect_service_ids(app_device_id),
    app_proxy_id = app_proxy_id,
    app_device_id = app_device_id,
  }
end

-- Control4 Mini Apps carry a service id per TV platform and no Apple TV key, so
-- MINIAPP_TYPE and APP_ID never resolve and APP_NAME goes stale. Other
-- platforms' values are better: Android often shares Apple's bundle id.
function C4MiniApps.collect_service_ids(device_id)
  if not (has_c4() and C4.GetDeviceVariables) then
    return {}
  end
  local ok, vars = pcall(function() return C4:GetDeviceVariables(device_id) end)
  if not ok then
    return {}
  end
  local values, seen = {}, {}
  for _, var in pairs(vars or {}) do
    local var_name = tostring(var and var.name or "")
    local value = var and var.value
    if var_name:match("^UM_") and type(value) == "string" and value ~= "" and not seen[value] then
      seen[value] = true
      values[#values + 1] = value
    end
  end
  -- GetDeviceVariables has no defined order; sort so resolution is repeatable.
  table.sort(values)
  return values
end

local function strip_launch_verb_prefix(value)
  local without_verb = value:match("^[%u_]+%s+(%S+)$")
  if without_verb and without_verb:find(".", 1, true) then
    return without_verb
  end
  return value
end

local function looks_like_bundle_id(value)
  return value:find(".", 1, true) ~= nil and not value:find(" ", 1, true)
end

function C4MiniApps.split_service_ids(service_ids)
  local bundles, names = {}, {}
  for _, service_id in ipairs(service_ids or {}) do
    local value = strip_launch_verb_prefix(service_id)
    if looks_like_bundle_id(value) then
      bundles[#bundles + 1] = value
    else
      names[#names + 1] = value
    end
  end
  return bundles, names
end

function C4MiniApps.resolve_miniapp_service(binding_id, params)
  local bound = C4MiniApps.resolve_bound_minidriver(binding_id)
  local configured = C4MiniApps.resolve(binding_id, params)
  if not configured then
    return bound
  end
  if bound and bound.app_proxy_id then
    configured.app_proxy_id = configured.app_proxy_id or bound.app_proxy_id
    configured.app_device_id = configured.app_device_id or bound.app_device_id
  end
  return configured
end

function C4MiniApps.hide_proxy_in_all_rooms(binding_id)
  if not (has_c4() and C4.GetBoundConsumerDevices and C4.GetDevicesByC4iName and C4.SendToDevice) then
    return
  end

  local id, name = next(C4:GetBoundConsumerDevices(C4:GetDeviceID(), binding_id) or {})
  if not id then
    return
  end

  Log.debug("hiding proxy " .. tostring(name) .. " in all rooms")
  for room_id in pairs(C4:GetDevicesByC4iName("roomdevice.c4i") or {}) do
    C4:SendToDevice(room_id, "SET_DEVICE_HIDDEN_STATE", {
      PROXY_GROUP = "ALL",
      DEVICE_ID = id,
      IS_HIDDEN = true,
    })
  end
end

function C4MiniApps.register_rooms()
  if not (has_c4() and C4.GetDevicesByC4iName and C4.GetDeviceVariable) then
    return
  end

  local rooms = C4:GetDevicesByC4iName("roomdevice.c4i") or {}
  C4MiniApps.room_sources = {}
  for room_id in pairs(rooms) do
    C4MiniApps.room_sources[room_id] = tonumber(C4:GetDeviceVariable(room_id, 1000)) or 0
    RegisterVariableListener(room_id, 1000, function(idDevice, _, strValue)
      C4MiniApps.room_sources[idDevice] = tonumber(strValue) or 0
      if C4Driver.MSP then C4Driver.MSP.room_source_changed(idDevice, strValue) end
    end)
  end
end

function C4MiniApps.reselect_passthrough_if_needed(app_proxy_id)
  if not (has_c4() and C4.GetBoundConsumerDevices and C4.SendToDevice) then
    return
  end

  local passthrough_proxy_device_id = C4MiniApps.resolve_own_passthrough_device_id()
  if not passthrough_proxy_device_id then
    return
  end

  local function reselect()
    for room_id, device_id in pairs(C4MiniApps.room_sources or {}) do
      if device_id == app_proxy_id then
        C4:SendToDevice(room_id, "SELECT_VIDEO_DEVICE", {
          deviceid = passthrough_proxy_device_id,
          DEVICE_ID = passthrough_proxy_device_id,
        })
        C4MiniApps.verify_room_selection(room_id, passthrough_proxy_device_id, "return to this driver")
      end
    end
  end

  if has_c4() and type(SetTimer) == "function" then
    SetTimer("AppleTV_reselect_passthrough", 500, reselect)
  else
    reselect()
  end
end

function C4MiniApps.normalize_proxy_button(command, params)
  params = params or {}
  local action = params.ACTION or params.action or params.INPUT_ACTION or params.input_action
  if command:match("^START_") then
    action = "down"
    command = command:gsub("^START_", "")
  elseif command:match("^STOP_") then
    action = "up"
    command = command:gsub("^STOP_", "")
  elseif command:match("^END_") then
    action = "up"
    command = command:gsub("^END_", "")
  elseif params.BEGIN then
    action = "down"
  elseif params.DURATION then
    action = "up"
  end
  return command, action
end

function C4MiniApps.mapped_button_action(command, action)
  local property_name = C4MiniApps.button_properties[command] or (command .. " Button")
  local configured = Properties and Properties[property_name] or nil
  configured = configured or C4MiniApps.button_defaults[command]
  if not configured or configured == "" then
    return nil, nil, false
  end
  if configured == "Do Nothing" then
    return nil, nil, true
  end

  local mapped = {
    ["Home"] = { "HOME", nil },
    ["TV/Home"] = { "HOME", nil },
    ["Menu"] = { "MENU", nil },
    ["Back"] = { "MENU", nil },
    ["Guide"] = { "GUIDE", nil },
    ["Select"] = { "SELECT", nil },
    ["Play/Pause"] = { "PLAY_PAUSE", nil },
    ["Up"] = { "UP", nil },
    ["Down"] = { "DOWN", nil },
    ["Left"] = { "LEFT", nil },
    ["Right"] = { "RIGHT", nil },
  }
  local entry = mapped[configured]
  if not entry then
    Log.error("unknown " .. property_name .. " mapping: " .. tostring(configured))
    return nil, nil, true
  end
  return entry[1], action or entry[2], true
end

function C4MiniApps.handle_proxy_command(binding_id, command, params)
  if binding_id == nil or command == nil then
    return nil
  end

  params = params or {}

  if command == "BINDING_CHANGE_ACTION" or command == "CONNECT_OUTPUT" then
    return nil
  end

  if binding_id == C4MiniApps.SWITCHER_PROXY and command == "PASSTHROUGH" then
    binding_id = C4MiniApps.PASSTHROUGH_PROXY
    command = params.PASSTHROUGH_COMMAND
  end
  command, params._resolved_action = C4MiniApps.normalize_proxy_button(tostring(command or ""), params)

  if binding_id == C4MiniApps.SWITCHER_PROXY and command == "SET_INPUT" then
    local input = tonumber(params.INPUT)
    if input and C4MiniApps.is_binding(input) then
      local service = C4MiniApps.resolve_bound_minidriver(input) or C4MiniApps.bindings[input]
      if service then
        return C4MiniApps.launch_service(service, service.app_proxy_id)
      end
      Log.error("mini app selected without a " .. C4MiniApps.MINIAPP_TYPE .. " service id on input " .. tostring(input))
      return nil
    end
  end

  if C4MiniApps.is_binding(binding_id) then
    local service = C4MiniApps.resolve_miniapp_service(binding_id, params)
    if service then
      return C4MiniApps.launch_service(service, service.app_proxy_id)
    end
    Log.error("mini app selected without a service id on binding " .. tostring(binding_id))
    return nil
  end

  if command == "ON" then
    if not Companion.client or Companion.client.state == "DISCONNECTED" then
      C4Driver.connect_companion()
    end
    C4Driver.ensure_airplay_monitor_for_room("room on")
    C4Driver.request_menu_tap_on_select()
    return
  end
  if command == "OFF" then
    C4Driver.cancel_menu_tap_on_select("room off")
    C4Driver.drop_deferred_launch("room off")
    C4Driver.release_held_button("room off")
    local mapped_hid, mapped_action, handled_mapping = C4MiniApps.mapped_button_action(command, params._resolved_action)
    if handled_mapping and mapped_hid then
      if Companion.credentials or (Driver.state and Driver.state.companion_credentials) then
        C4Driver.ensure_companion_client()
      end
      if not C4MiniApps.is_duplicate_power_off_action(mapped_hid) then
        Log.debug("power-off action queued: " .. tostring(mapped_hid))
        Companion.button_action(mapped_hid, mapped_action, { priority = true })
      end
    end
    C4Driver.stop_airplay_monitor("room off")
    return
  end

  local remote_command = {
    UP = "UP",
    DOWN = "DOWN",
    LEFT = "LEFT",
    RIGHT = "RIGHT",
    SELECT = "SELECT",
    ENTER = "SELECT",
    MENU = "MENU",
    BACK = "MENU",
    HOME = "HOME",
    PLAY = "PLAY_PAUSE",
    PAUSE = "PLAY_PAUSE",
    PLAY_PAUSE = "PLAY_PAUSE",
    STOP = "PLAY_PAUSE",
    SKIP_FWD = "RIGHT",
    SKIP_REV = "LEFT",
    GUIDE = "GUIDE",
  }

  local action = params._resolved_action

  local mapped_hid, mapped_action, handled_mapping = C4MiniApps.mapped_button_action(command, action)
  if handled_mapping then
    if mapped_hid then
      if Companion.credentials or (Driver.state and Driver.state.companion_credentials) then
        C4Driver.ensure_companion_client()
      end
      C4Driver.ensure_airplay_monitor_for_room("remote command")
      return C4Driver.remote_button_action(mapped_hid, mapped_action)
    end
    return nil
  end

  local hid = remote_command[command]
  if hid then
    if Companion.credentials or (Driver.state and Driver.state.companion_credentials) then
      C4Driver.ensure_companion_client()
    end
    C4Driver.ensure_airplay_monitor_for_room("remote command")
    return C4Driver.remote_button_action(hid, action)
  end

  Log.debug("unhandled proxy command " .. tostring(command))
  return nil
end

local AirPlayControlClient = {}
local AirPlayEventChannelClient = {}
local AirPlayDataChannelClient = {}

local PB = {}

function PB.varint(value)
  assert(type(value) == "number" and value >= 0, "protobuf varint must be unsigned")
  local out = {}
  repeat
    local byte = value % 128
    value = math.floor(value / 128)
    if value > 0 then byte = byte + 128 end
    out[#out + 1] = string.char(byte)
  until value == 0
  return table.concat(out)
end

function PB.key(field, wire_type)
  return PB.varint(field * 8 + wire_type)
end

function PB.field_varint(field, value)
  return PB.key(field, 0) .. PB.varint(value)
end

function PB.field_string(field, value)
  value = tostring(value or "")
  return PB.key(field, 2) .. PB.varint(#value) .. value
end

function PB.field_message(field, value)
  return PB.key(field, 2) .. PB.varint(#value) .. value
end

local _PB_POW2 = {}
for _i = 0, 63, 7 do _PB_POW2[_i] = 2 ^ _i end

function PB.read_varint(data, index)
  local shift = 0
  local value = 0
  while true do
    local b = data:byte(index)
    assert(b, "truncated protobuf varint")
    index = index + 1
    value = value + (b % 128) * _PB_POW2[shift]
    if b < 128 then
      return value, index
    end
    shift = shift + 7
    assert(shift <= 63, "protobuf varint too large")
  end
end

function PB.describe(data)
  local parts = {}
  local index = 1
  while index <= #data and #parts < 10 do
    local ok, key_or_err = pcall(PB.read_varint, data, index)
    if not ok then break end
    local key
    key, index = PB.read_varint(data, index)
    local field = math.floor(key / 8)
    local wire = key % 8
    if wire == 0 then
      local value
      value, index = PB.read_varint(data, index)
      parts[#parts + 1] = tostring(field) .. "=" .. tostring(value)
    elseif wire == 2 then
      local length
      length, index = PB.read_varint(data, index)
      local value = data:sub(index, index + length - 1)
      index = index + length
      local printable = value:gsub("[^%g ]", ".")
      if #printable > 48 then printable = printable:sub(1, 48) .. "..." end
      parts[#parts + 1] = tostring(field) .. "=\"" .. printable .. "\""
    else
      parts[#parts + 1] = tostring(field) .. "(wire=" .. tostring(wire) .. ")"
      break
    end
  end
  return table.concat(parts, " ")
end

local PB_MESSAGE_TYPES = {
  [1] = "SEND_COMMAND_MESSAGE",
  [2] = "SEND_COMMAND_RESULT_MESSAGE",
  [3] = "GET_STATE_MESSAGE",
  [4] = "SET_STATE_MESSAGE",
  [15] = "DEVICE_INFO_MESSAGE",
  [16] = "CLIENT_UPDATES_CONFIG_MESSAGE",
  [23] = "KEYBOARD_MESSAGE",
  [24] = "GET_KEYBOARD_SESSION_MESSAGE",
  [32] = "PLAYBACK_QUEUE_REQUEST_MESSAGE",
  [38] = "SET_CONNECTION_STATE_MESSAGE",
  [46] = "SET_NOW_PLAYING_CLIENT_MESSAGE",
  [47] = "SET_NOW_PLAYING_PLAYER_MESSAGE",
  [55] = "UPDATE_CLIENT_MESSAGE",
  [56] = "UPDATE_CONTENT_ITEM_MESSAGE",
  [58] = "UPDATE_PLAYER_MESSAGE",
  [65] = "UPDATE_OUTPUT_DEVICE_MESSAGE",
  [72] = "SET_DEFAULT_SUPPORTED_COMMANDS_MESSAGE",
}

function PB.scan(data)
  local fields = {}
  local index = 1
  while index <= #data do
    local key
    key, index = PB.read_varint(data, index)
    local field = math.floor(key / 8)
    local wire = key % 8
    local value
    if wire == 0 then
      value, index = PB.read_varint(data, index)
    elseif wire == 1 then
      value = data:sub(index, index + 7)
      index = index + 8
    elseif wire == 2 then
      local length
      length, index = PB.read_varint(data, index)
      value = data:sub(index, index + length - 1)
      index = index + length
    elseif wire == 5 then
      value = data:sub(index, index + 3)
      index = index + 4
    else
      error("unsupported protobuf wire type " .. tostring(wire))
    end
    fields[#fields + 1] = { field = field, wire = wire, value = value }
  end
  return fields
end

function PB.first_field(data, field, wire)
  local ok, fields = pcall(PB.scan, data)
  if not ok then return nil end
  for _, item in ipairs(fields) do
    if item.field == field and (wire == nil or item.wire == wire) then
      return item.value
    end
  end
  return nil
end

function PB.string_field(data, field)
  return PB.first_field(data, field, 2)
end

function PB.varint_field(data, field)
  return PB.first_field(data, field, 0)
end

function PB.double_field(data, field)
  local raw = PB.first_field(data, field, 1)
  return raw and #raw == 8 and decode_float64_le(raw, 1) or nil
end

function PB.float_field(data, field)
  local raw = PB.first_field(data, field, 5)
  return raw and #raw == 4 and decode_float32_le(raw, 1) or nil
end

function PB.bool_text(value)
  if value == nil then return nil end
  return value == 0 and "false" or "true"
end

function PB.summarize_now_playing_client(data)
  if not data then return nil end
  local parts = {}
  local bundle = PB.string_field(data, 2)
  local parent = PB.string_field(data, 3)
  local display = PB.string_field(data, 7)
  if bundle then parts[#parts + 1] = "bundle=" .. bundle end
  if display then parts[#parts + 1] = "name=" .. display end
  if parent then parts[#parts + 1] = "parent=" .. parent end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.summarize_now_playing_player(data)
  if not data then return nil end
  local parts = {}
  local identifier = PB.string_field(data, 1)
  local display = PB.string_field(data, 2)
  local default = PB.bool_text(PB.varint_field(data, 3))
  if identifier then parts[#parts + 1] = "player=" .. identifier end
  if display then parts[#parts + 1] = "player_name=" .. display end
  if default then parts[#parts + 1] = "default=" .. default end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.summarize_player_path(data)
  if not data then return nil end
  local parts = {}
  local client = PB.summarize_now_playing_client(PB.first_field(data, 2, 2))
  local player = PB.summarize_now_playing_player(PB.first_field(data, 3, 2))
  if client then parts[#parts + 1] = client end
  if player then parts[#parts + 1] = player end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.summarize_content_metadata(data)
  if not data then return nil end
  local parts = {}
  local title = PB.string_field(data, 1)
  local subtitle = PB.string_field(data, 2)
  local album = PB.string_field(data, 6)
  local artist = PB.string_field(data, 7)
  local series = PB.string_field(data, 63)
  local service = PB.string_field(data, 76)
  if title then parts[#parts + 1] = "title=" .. title end
  if subtitle then parts[#parts + 1] = "subtitle=" .. subtitle end
  if artist then parts[#parts + 1] = "artist=" .. artist end
  if album then parts[#parts + 1] = "album=" .. album end
  if series then parts[#parts + 1] = "series=" .. series end
  if service then parts[#parts + 1] = "service=" .. service end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.copy_content_metadata(data, target)
  if not data or type(target) ~= "table" then return end
  local title = PB.string_field(data, 1)
  local album = PB.string_field(data, 6)
  local artist = PB.string_field(data, 7)
  if title and title ~= "" then target.title = title end
  if artist and artist ~= "" then target.artist = artist end
  if album and album ~= "" then target.album = album end
end

-- The playing item: the one flagged isCurrentlyPlaying, else the one at location
function PB.current_queue_item(queue)
  if not queue then return nil end
  local ok, fields = pcall(PB.scan, queue)
  if not ok then return nil end
  local items = {}
  for _, item in ipairs(fields) do
    if item.field == 2 and item.wire == 2 then
      local metadata = PB.first_field(item.value, 2, 2)
      if metadata and PB.varint_field(metadata, 27) == 1 then return item.value end
      items[#items + 1] = item.value
    end
  end
  return items[(PB.varint_field(queue, 1) or 0) + 1] or items[1]
end

-- artworkIdentifier is usually an image URL template ({w}x{h}{c}.{f})
function PB.artwork_url(value)
  if type(value) ~= "string" or not value:match("^https?://") then return nil end
  return (value:gsub("{w}", "600"):gsub("{h}", "600"):gsub("{c}", "bb"):gsub("{f}", "jpg"))
end

function PB.copy_content_item(item, target, with_text)
  local id = PB.string_field(item, 1)
  if id and id ~= "" then target.item_id = id end
  local metadata = PB.first_field(item, 2, 2)
  if not metadata then return end
  if with_text then PB.copy_content_metadata(metadata, target) end
  local series = PB.string_field(metadata, 63)
  if series and series ~= "" then target.series = series end
  target.duration = target.duration or PB.double_field(metadata, 14)
  target.elapsed = target.elapsed or PB.double_field(metadata, 35)
  target.rate = target.rate or PB.float_field(metadata, 39)
  target.media_type = PB.varint_field(metadata, 64) or target.media_type
  target.artwork_url = PB.artwork_url(PB.string_field(metadata, 80)) or
    PB.artwork_url(PB.string_field(metadata, 70)) or target.artwork_url
end

function PB.summarize_playback_queue(data)
  if not data then return nil end
  local parts = {}
  local location = PB.varint_field(data, 1)
  if location then parts[#parts + 1] = "location=" .. tostring(location) end
  local ok, fields = pcall(PB.scan, data)
  if ok then
    for _, item in ipairs(fields) do
      if item.field == 2 and item.wire == 2 then
        local item_id = PB.string_field(item.value, 1)
        local metadata = PB.summarize_content_metadata(PB.first_field(item.value, 2, 2))
        if item_id or metadata then
          local item_parts = {}
          if item_id then item_parts[#item_parts + 1] = "id=" .. item_id end
          if metadata then item_parts[#item_parts + 1] = metadata end
          parts[#parts + 1] = "item={" .. table.concat(item_parts, " ") .. "}"
          break
        end
      end
    end
  end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.summarize_state_like(data)
  if not data then return nil end
  local parts = {}
  local metadata = PB.summarize_content_metadata(PB.first_field(data, 1, 2))
  local queue = PB.summarize_playback_queue(PB.first_field(data, 3, 2))
  local display_id = PB.string_field(data, 4)
  local display_name = PB.string_field(data, 5)
  local state = PB.varint_field(data, 6)
  local path = PB.summarize_player_path(PB.first_field(data, 9, 2))
  if display_id then parts[#parts + 1] = "display_id=" .. display_id end
  if display_name then parts[#parts + 1] = "display=" .. display_name end
  if state then parts[#parts + 1] = "playback_state=" .. tostring(state) end
  if path then parts[#parts + 1] = "path={" .. path .. "}" end
  if metadata then parts[#parts + 1] = "metadata={" .. metadata .. "}" end
  if queue then parts[#parts + 1] = "queue={" .. queue .. "}" end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.summarize_device_info(data)
  if not data then return nil end
  local parts = {}
  local name = PB.string_field(data, 2)
  local model = PB.string_field(data, 3)
  local build = PB.string_field(data, 4)
  local app = PB.string_field(data, 5)
  local media_app = PB.string_field(data, 12)
  if name then parts[#parts + 1] = "name=" .. name end
  if model then parts[#parts + 1] = "model=" .. model end
  if build then parts[#parts + 1] = "build=" .. build end
  if app then parts[#parts + 1] = "app=" .. app end
  if media_app then parts[#parts + 1] = "media_app=" .. media_app end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.describe_protocol_message(data)
  local message_type = PB.varint_field(data, 1)
  local type_name = PB_MESSAGE_TYPES[message_type] or ("TYPE_" .. tostring(message_type))
  local parts = { type_name }
  local identifier = PB.string_field(data, 2)
  local error_code = PB.varint_field(data, 4)
  if identifier then parts[#parts + 1] = "id=" .. identifier end
  if error_code and error_code ~= 0 then parts[#parts + 1] = "error=" .. tostring(error_code) end

  local summary
  if message_type == 4 then
    summary = PB.summarize_state_like(PB.first_field(data, 9, 2))
  elseif message_type == 15 then
    summary = PB.summarize_device_info(PB.first_field(data, 20, 2))
  elseif message_type == 46 or message_type == 55 then
    local inner = PB.first_field(data, message_type == 46 and 50 or 59, 2)
    summary = PB.summarize_now_playing_client(PB.first_field(inner or "", 1, 2))
  elseif message_type == 47 or message_type == 58 then
    local inner = PB.first_field(data, message_type == 47 and 51 or 62, 2)
    summary = PB.summarize_player_path(PB.first_field(inner or "", 1, 2))
  elseif message_type == 72 then
    summary = PB.summarize_state_like(PB.first_field(data, 75, 2))
  end
  if summary then parts[#parts + 1] = summary end
  return table.concat(parts, " ")
end

function PB.extract_protocol_update(data)
  local message_type = PB.varint_field(data, 1)
  local update = {}

  local function copy_client(client)
    if not client then return end
    local bundle = PB.string_field(client, 2)
    local name = PB.string_field(client, 7)
    if bundle and bundle ~= "" then update.app_bundle = bundle end
    if name and name ~= "" then update.app_name = name end
  end

  local function copy_now_playing_info(info)
    if not info then return end
    local album = PB.string_field(info, 1)
    local artist = PB.string_field(info, 2)
    local title = PB.string_field(info, 9)
    if title and title ~= "" then update.title = title end
    if artist and artist ~= "" then update.artist = artist end
    if album and album ~= "" then update.album = album end
    update.duration = update.duration or PB.double_field(info, 3)
    update.elapsed = update.elapsed or PB.double_field(info, 4)
    update.rate = update.rate or PB.float_field(info, 5)
  end

  local function copy_state_like(state)
    if not state then return end
    copy_now_playing_info(PB.first_field(state, 1, 2))
    local item = PB.current_queue_item(PB.first_field(state, 3, 2))
    if item then
      PB.copy_content_item(item, update, not (update.title or update.artist or update.album))
    end
    local playback_state = PB.varint_field(state, 6)
    if playback_state ~= nil then update.playback_state = playback_state end
    local path = PB.first_field(state, 9, 2)
    if path then
      copy_client(PB.first_field(path, 2, 2))
    end
  end

  if message_type == 4 then
    copy_state_like(PB.first_field(data, 9, 2))
  elseif message_type == 46 or message_type == 55 then
    local inner = PB.first_field(data, message_type == 46 and 50 or 59, 2)
    copy_client(PB.first_field(inner or "", 1, 2))
  elseif message_type == 56 then
    -- UpdateContentItem patches fields of an item already announced
    local inner = PB.first_field(data, 60, 2)
    local item = PB.first_field(inner or "", 1, 2)
    if item then
      PB.copy_content_item(item, update, true)
      update.partial = true
    end
    copy_client(PB.first_field(PB.first_field(inner or "", 2, 2) or "", 2, 2))
  elseif message_type == 72 then
    copy_state_like(PB.first_field(data, 75, 2))
  end

  update.message_type = message_type
  for _, key in ipairs({ "app_bundle", "app_name", "title", "artist", "album", "playback_state",
      "artwork_url", "duration", "elapsed", "item_id" }) do
    if update[key] ~= nil then return update end
  end
  return nil
end

function PB.uuid(crypto)
  crypto = crypto or Crypto
  local h = Bytes.hex(crypto_method(crypto, "random_bytes")(16))
  return string.upper(h:sub(1, 8) .. "-" ..
    h:sub(9, 12) .. "-" ..
    h:sub(13, 16) .. "-" ..
    h:sub(17, 20) .. "-" ..
    h:sub(21, 32))
end

function PB.protocol_message(message_type, extension_field, extension_body, crypto, identifier)
  crypto = crypto or Crypto
  local out = {
    PB.field_varint(1, message_type),
    PB.field_varint(4, 0),
    PB.field_string(85, PB.uuid(crypto)),
  }
  if identifier then
    table.insert(out, 2, PB.field_string(2, identifier))
  end
  if extension_field and extension_body then
    out[#out + 1] = PB.field_message(extension_field, extension_body)
  end
  return table.concat(out)
end

function PB.device_info(client_id, crypto, identifier)
  local info = table.concat({
    PB.field_string(1, tostring(client_id or "Control4")),
    PB.field_string(2, "Control4"),
    PB.field_string(3, "iPhone"),
    PB.field_string(4, "20A"),
    PB.field_string(5, "com.apple.TVRemote"),
    PB.field_string(6, "344.28"),
    PB.field_varint(7, 1),
    PB.field_varint(8, 108),
    PB.field_varint(9, 1),
    PB.field_varint(10, 1),
    PB.field_string(12, "com.apple.TVMusic"),
    PB.field_varint(13, 1),
    PB.field_varint(14, 1),
    PB.field_varint(15, 1),
    PB.field_varint(17, 2),
    PB.field_varint(21, 1),
    PB.field_varint(22, 1),
  })
  return PB.protocol_message(15, 20, info, crypto, identifier)
end

function PB.set_connection_state(crypto)
  return PB.protocol_message(38, 42, PB.field_varint(1, 2), crypto)
end

function PB.client_updates_config(crypto, identifier)
  local config = table.concat({
    PB.field_varint(1, 1),
    PB.field_varint(2, 0),
    PB.field_varint(3, 1),
    PB.field_varint(4, 1),
    PB.field_varint(5, 1),
  })
  return PB.protocol_message(16, 21, config, crypto, identifier)
end

function PB.get_keyboard_session(crypto, identifier)
  return PB.protocol_message(24, nil, nil, crypto, identifier)
end

local DATA_HEADER_LENGTH = 32

function AirPlayDataChannelClient.new(options)
  options = options or {}
  return setmetatable({
    host = options.host,
    port = options.port,
    session = HAPSession.new(options.output_key, options.input_key, options.crypto or Crypto),
    crypto = options.crypto or Crypto,
    transport = options.transport,
    buffer = "",
    send_seqno = 0x100000000 + 1,
    client_id = options.client_id,
    startup_stage = "idle",
    on_connected = options.on_connected,
    on_activity = options.on_activity,
    on_error = options.on_error,
  }, { __index = AirPlayDataChannelClient })
end

function AirPlayDataChannelClient:connect()
  assert(type(self.host) == "string" and self.host ~= "", "AirPlay data host is required")
  assert(type(self.port) == "number", "AirPlay data port is required")
  self.closed = false

  if self.transport then
    if self.on_connected then self.on_connected(self) end
    return self
  end

  assert(has_c4() and C4.CreateTCPClient, "Control4 TCP client is not available")
  Log.debug("AirPlay data channel TCP connect requested: host=" .. tostring(self.host) ..
    " port=" .. tostring(self.port))
  local client
  client = C4:CreateTCPClient()
    :OnConnect(function(tcp_client)
      Log.debug("AirPlay data channel TCP connected")
      self.transport = tcp_client
      if self.on_connected then self.on_connected(self) end
      self:send_bootstrap()
      tcp_client:ReadUpTo(4096)
    end)
    :OnRead(function(tcp_client, data)
      Log.debug("AirPlay data channel TCP read: bytes=" .. tostring(#(data or "")))
      if self.on_activity then self.on_activity("read") end
      local ok, err = pcall(function() self:receive(data or "") end)
      if not ok then
        Log.error("AirPlay data channel receive failed: " .. tostring(err))
        if self.on_error then self.on_error(err) end
        self:close()
        return
      end
      tcp_client:ReadUpTo(4096)
    end)
    :OnDisconnect(function(_, err_code, err_msg)
      Log.debug("AirPlay data channel TCP disconnected: code=" .. tostring(err_code) ..
        " message=" .. tostring(err_msg))
      self.transport = nil
      local on_error = self.on_error
      if not self.closed and on_error then on_error(err_msg or err_code or "disconnect") end
      if not self.closed then self:release_runtime_state(true) end
    end)
    :OnError(function(_, err_code, err_msg)
      Log.error("AirPlay data channel TCP error: code=" .. tostring(err_code) ..
        " message=" .. tostring(err_msg))
      self.transport = nil
      local on_error = self.on_error
      if on_error then on_error(err_msg or err_code) end
      self:release_runtime_state(true)
    end)
    :Connect(self.host, self.port)
  self.transport = client
  return self
end

function AirPlayDataChannelClient:encode_message(message_type, command, seqno, payload)
  payload = payload or ""
  message_type = message_type .. string.rep("\0", math.max(0, 12 - #message_type))
  command = command .. string.rep("\0", math.max(0, 4 - #command))
  local seqno_bytes
  if type(seqno) == "string" then
    assert(#seqno == 8, "AirPlay data channel seqno bytes must be 8 bytes")
    seqno_bytes = seqno
  else
    seqno_bytes = Bytes.uint_be(seqno, 8)
  end
  local size = DATA_HEADER_LENGTH + #payload
  return Bytes.uint_be(size, 4) ..
    message_type:sub(1, 12) ..
    command:sub(1, 4) ..
    seqno_bytes ..
    Bytes.uint_be(0, 4) ..
    payload
end

function AirPlayDataChannelClient:send_payload(plist_payload)
  assert(self.transport, "AirPlay data channel is not connected")
  local frame = self:encode_message("sync", "comm", self.send_seqno, BPlist.encode(plist_payload))
  Log.debug("AirPlay data channel send frame: seqno=" .. tostring(self.send_seqno) ..
    " payload_len=" .. tostring(#frame - DATA_HEADER_LENGTH))
  self.send_seqno = self.send_seqno + 1
  return self.transport:Write(self.session:encrypt(frame))
end

function AirPlayDataChannelClient:send_protobuf(message)
  local payload = PB.varint(#message) .. message
  return self:send_payload({ params = { data = BPlist.bytes(payload) } })
end

function AirPlayDataChannelClient:send_bootstrap()
  local device_info_id = PB.uuid(self.crypto)
  self.startup_stage = "device_info_sent"
  Log.debug("AirPlay data channel bootstrap: sending MRP device info")
  self:send_protobuf(PB.device_info(self.client_id, self.crypto, device_info_id))
end

function AirPlayDataChannelClient:send_post_device_info_bootstrap()
  if self.startup_stage == "post_device_info_sent" then
    return
  end
  self.startup_stage = "post_device_info_sent"
  local updates_id = PB.uuid(self.crypto)
  local keyboard_id = PB.uuid(self.crypto)
  Log.debug("AirPlay data channel bootstrap: sending MRP connection state")
  self:send_protobuf(PB.set_connection_state(self.crypto))
  Log.debug("AirPlay data channel bootstrap: sending MRP client updates config")
  self:send_protobuf(PB.client_updates_config(self.crypto, updates_id))
  Log.debug("AirPlay data channel bootstrap: sending MRP keyboard session request")
  self:send_protobuf(PB.get_keyboard_session(self.crypto, keyboard_id))
end

function AirPlayDataChannelClient:send_heartbeat()
  Log.debug("AirPlay data channel heartbeat: sending MRP connection state")
  return self:send_protobuf(PB.set_connection_state(self.crypto))
end

function AirPlayDataChannelClient:send_reply(seqno)
  assert(self.transport, "AirPlay data channel is not connected")
  local frame = self:encode_message("rply", "\0\0\0\0", seqno, "")
  local seqno_log = type(seqno) == "string" and Bytes.hex(seqno) or tostring(seqno)
  Log.debug("AirPlay data channel send reply: seqno=" .. seqno_log)
  return self.transport:Write(self.session:encrypt(frame))
end

function AirPlayDataChannelClient:receive(data)
  local plaintext = self.session:decrypt(data)
  if plaintext == "" then return end
  self.buffer = self.buffer .. plaintext
  enforce_buffer_limit(self, "buffer", AirPlay.receive_buffer_max, "AirPlay data channel buffer")

  while #self.buffer >= DATA_HEADER_LENGTH do
    local size = Bytes.read_uint_be(self.buffer, 1, 4)
    if size < DATA_HEADER_LENGTH then
      local err = "AirPlay data channel invalid frame size=" .. tostring(size)
      Log.error(err .. ", closing")
      self.buffer = ""
      if self.on_error then self.on_error(err) end
      self:close()
      return
    end
    if #self.buffer < size then
      return
    end
    local frame = self.buffer:sub(1, size)
    self.buffer = self.buffer:sub(size + 1)
    local message_type = frame:sub(5, 16):gsub("%z+$", "")
    local command = frame:sub(17, 20):gsub("%z+$", "")
    local seqno_bytes = frame:sub(21, 28)
    local seqno = Bytes.read_uint_be(frame, 21, 8)
    local payload = frame:sub(DATA_HEADER_LENGTH + 1)
    self:handle_payload(message_type, seqno_bytes, payload)
  end
end

function AirPlayDataChannelClient:handle_payload(message_type, seqno, payload)
  if payload ~= "" then
    local ok, decoded = pcall(BPlist.decode, payload)
    if ok and type(decoded) == "table" then
      local data = decoded.params and decoded.params.data
      if type(data) == "table" and data.__bplist_type == "bytes" then
        local ok_desc, value_or_err, next_index = pcall(PB.read_varint, data.data, 1)
        if ok_desc and value_or_err and next_index then
          local raw_message = data.data:sub(next_index, next_index + value_or_err - 1)
          local ok_update, update = pcall(PB.extract_protocol_update, raw_message)
          if ok_update and update and C4Driver and C4Driver.handle_airplay_mrp_update then
            C4Driver.handle_airplay_mrp_update(update)
          end
          if PB.varint_field(raw_message, 1) == 15 then
            self:send_post_device_info_bootstrap()
          end
          -- Rendering the description walks the whole protobuf and costs ~1.7x the
          -- real work above, for a log line that is discarded when debug is off.
          if Log.is_debug() then
            local ok_protocol, protocol_description = pcall(PB.describe_protocol_message, raw_message)
            local description = ok_protocol and protocol_description or PB.describe(raw_message)
            if description ~= "" and not description:match("^UPDATE_OUTPUT_DEVICE_MESSAGE") then
              Log.debug("AirPlay MRP: " .. description)
            end
          end
        end
      end
    end
  end
  if message_type == "sync" then
    self:send_reply(seqno)
  end
end

function AirPlayDataChannelClient:release_runtime_state(clear_callbacks)
  self.buffer = ""
  if self.session then
    self.session.encrypted_buffer = ""
  end
  self.session = nil
  self.transport = nil
  self.startup_stage = "closed"
  if clear_callbacks then
    self.on_connected = nil
    self.on_activity = nil
    self.on_error = nil
    self.crypto = nil
    self.client_id = nil
  end
end

function AirPlayDataChannelClient:close()
  self.closed = true
  if self.transport and self.transport.Close then
    self.transport:Close()
  elseif self.transport and self.transport.close then
    self.transport:close()
  end
  self:release_runtime_state(true)
end

function AirPlayEventChannelClient.new(options)
  options = options or {}
  return setmetatable({
    host = options.host,
    port = options.port,
    session = HAPSession.new(options.output_key, options.input_key, options.crypto or Crypto),
    transport = options.transport,
    buffer = "",
    closed = false,
    on_connected = options.on_connected,
    on_error = options.on_error,
  }, { __index = AirPlayEventChannelClient })
end

function AirPlayEventChannelClient:connect()
  assert(type(self.host) == "string" and self.host ~= "", "AirPlay event host is required")
  assert(type(self.port) == "number", "AirPlay event port is required")
  self.closed = false

  if self.transport then
    if self.on_connected then self.on_connected(self) end
    return self
  end

  assert(has_c4() and C4.CreateTCPClient, "Control4 TCP client is not available")
  Log.debug("AirPlay event channel TCP connect requested: host=" .. tostring(self.host) ..
    " port=" .. tostring(self.port))
  local client
  client = C4:CreateTCPClient()
    :OnConnect(function(tcp_client)
      Log.debug("AirPlay event channel TCP connected")
      self.transport = tcp_client
      if self.on_connected then self.on_connected(self) end
      tcp_client:ReadUpTo(4096)
    end)
    :OnRead(function(tcp_client, data)
      Log.debug("AirPlay event channel TCP read: bytes=" .. tostring(#(data or "")))
      local ok, err = pcall(function() self:receive(data or "") end)
      if not ok then
        Log.error("AirPlay event channel receive failed: " .. tostring(err))
        if self.on_error then self.on_error(err) end
        self:close()
        return
      end
      tcp_client:ReadUpTo(4096)
    end)
    :OnDisconnect(function(_, err_code, err_msg)
      Log.debug("AirPlay event channel TCP disconnected: code=" .. tostring(err_code) ..
        " message=" .. tostring(err_msg))
      self.transport = nil
      local on_error = self.on_error
      if not self.closed and on_error then on_error(err_msg or err_code) end
      if not self.closed then self:release_runtime_state(true) end
    end)
    :OnError(function(_, err_code, err_msg)
      if self.closed then return end
      Log.error("AirPlay event channel TCP error: code=" .. tostring(err_code) ..
        " message=" .. tostring(err_msg))
      self.transport = nil
      local on_error = self.on_error
      if on_error then on_error(err_msg or err_code) end
      self:release_runtime_state(true)
    end)
    :Connect(self.host, self.port)
  self.transport = client
  return self
end

function AirPlayEventChannelClient:send_response(cseq, server)
  if not self.transport then return nil end
  local headers = {
    ["Content-Length"] = "0",
    ["Audio-Latency"] = "0",
  }
  if cseq then headers["CSeq"] = tostring(cseq) end
  if server then headers["Server"] = tostring(server) end
  local response = AirPlayHTTP.format_response(200, "OK", headers, "", "RTSP/1.0")
  Log.debug("AirPlay event channel send response: cseq=" .. tostring(cseq))
  return self.transport:Write(self.session:encrypt(response))
end

function AirPlayEventChannelClient:receive(data)
  local plaintext = self.session:decrypt(data)
  if plaintext == "" then return end
  self.buffer = self.buffer .. plaintext
  enforce_buffer_limit(self, "buffer", AirPlay.receive_buffer_max, "AirPlay event channel buffer")

  while true do
    local request, rest = AirPlayHTTP.try_parse_request(self.buffer)
    if not request then
      if rest ~= nil then self.buffer = rest end
      return
    end
    self.buffer = rest
    Log.debug("AirPlay event channel request: method=" .. tostring(request.method) ..
      " path=" .. tostring(request.path) ..
      " cseq=" .. tostring(request.headers.CSeq or request.headers.cseq) ..
      " body_len=" .. tostring(#(request.body or "")))
    self:send_response(request.headers.CSeq or request.headers.cseq, request.headers.Server or request.headers.server)
  end
end

function AirPlayEventChannelClient:release_runtime_state(clear_callbacks)
  self.buffer = ""
  if self.session then
    self.session.encrypted_buffer = ""
  end
  self.session = nil
  self.transport = nil
  if clear_callbacks then
    self.on_connected = nil
    self.on_error = nil
  end
end

function AirPlayEventChannelClient:close()
  self.closed = true
  if self.transport and self.transport.Close then
    self.transport:Close()
  elseif self.transport and self.transport.close then
    self.transport:close()
  end
  self:release_runtime_state(true)
end

function AirPlayControlClient.new(options)
  options = options or {}
  return setmetatable({
    host = options.host,
    port = options.port or 7000,
    credentials = options.credentials,
    crypto = options.crypto or Crypto,
    transport = options.transport,
    verifier = nil,
    session = nil,
    raw_buffer = "",
    http_buffer = "",
    connecting = false,
    connected = false,
    closed = false,
    state = "DISCONNECTED",
    probe = options.probe or "info",
    rtsp_cseq = 0,
    rtsp_session_id = nil,
    rtsp_dacp_id = nil,
    rtsp_active_remote = nil,
    event_port = nil,
    data_port = nil,
    data_seed = nil,
    event_channel = nil,
    data_channel = nil,
    on_info = options.on_info,
    on_tunnel_setup = options.on_tunnel_setup,
    on_activity = options.on_activity,
    on_error = options.on_error,
    on_disconnect = options.on_disconnect,
    on_state = options.on_state,
  }, { __index = AirPlayControlClient })
end

function AirPlayControlClient:set_state(state)
  if self.state ~= state then
    Log.debug("AirPlay control state: " .. tostring(self.state) .. " -> " .. tostring(state))
    self.state = state
  end
  if self.on_state then
    self.on_state(state)
  end
end

function AirPlayControlClient:send_plain(method, path, body, headers)
  local request = AirPlayHTTP.format_request(method, path, self.host, self.port, headers, body, "HTTP/1.1")
  Log.debug("AirPlay control send plain: " .. tostring(method) .. " " .. tostring(path) ..
    " body_len=" .. tostring(#(body or "")))
  return self.transport:Write(request)
end

function AirPlayControlClient:send_encrypted(method, path, body, headers)
  assert(self.session, "AirPlay encrypted session is not ready")
  local request = AirPlayHTTP.format_request(method, path, self.host, self.port, headers, body, "HTTP/1.1")
  Log.debug("AirPlay control send encrypted: " .. tostring(method) .. " " .. tostring(path) ..
    " plain_len=" .. tostring(#request))
  return self.transport:Write(self.session:encrypt(request))
end

function AirPlayControlClient:random_u32()
  local bytes = crypto_method(self.crypto, "random_bytes")(4)
  return Bytes.read_uint_be(bytes, 1, 4)
end

function AirPlayControlClient:random_hex(bytes)
  return string.upper(Bytes.hex(crypto_method(self.crypto, "random_bytes")(bytes)))
end

function AirPlayControlClient:uuid()
  local h = Bytes.hex(crypto_method(self.crypto, "random_bytes")(16))
  return string.upper(h:sub(1, 8) .. "-" ..
    h:sub(9, 12) .. "-" ..
    h:sub(13, 16) .. "-" ..
    h:sub(17, 20) .. "-" ..
    h:sub(21, 32))
end

function AirPlayControlClient:rtsp_uri()
  if not self.rtsp_session_id then
    self.rtsp_session_id = self:random_u32()
  end
  return "rtsp://" .. tostring(self.host) .. "/" .. tostring(self.rtsp_session_id)
end

function AirPlayControlClient:send_rtsp(method, body, headers)
  self.rtsp_cseq = self.rtsp_cseq + 1
  self.rtsp_dacp_id = self.rtsp_dacp_id or self:random_hex(8)
  self.rtsp_active_remote = self.rtsp_active_remote or self:random_u32()

  headers = headers or {}
  headers["CSeq"] = tostring(self.rtsp_cseq)
  headers["DACP-ID"] = self.rtsp_dacp_id
  headers["Active-Remote"] = tostring(self.rtsp_active_remote)
  headers["Client-Instance"] = self.rtsp_dacp_id
  if body and body ~= "" then
    headers["Content-Type"] = headers["Content-Type"] or "application/x-apple-binary-plist"
  end

  local uri = self:rtsp_uri()
  local request = AirPlayHTTP.format_request(method, uri, self.host, self.port, headers, body or "", "RTSP/1.0")
  Log.debug("AirPlay RTSP send: method=" .. tostring(method) ..
    " cseq=" .. tostring(self.rtsp_cseq) ..
    " body_len=" .. tostring(#(body or "")))
  return self.transport:Write(self.session:encrypt(request))
end

function AirPlayControlClient:build_event_setup_plist()
  local txt = AirPlay.txt or {}
  return BPlist.encode({
    isRemoteControlOnly = true,
    osName = "tvOS",
    sourceVersion = "550.10",
    timingProtocol = "None",
    model = txt.model or "AppleTV",
    deviceID = txt.deviceid or txt.deviceID or "",
    osVersion = txt.osvers or "",
    osBuildVersion = txt.osbuild or "",
    macAddress = txt.deviceid or "",
    sessionUUID = self:uuid(),
    name = "Control4",
  })
end

function AirPlayControlClient:build_data_setup_plist()
  self.data_seed = self:random_u32()
  return BPlist.encode({
    streams = {
      {
        controlType = 2,
        channelID = self:uuid(),
        seed = self.data_seed,
        clientUUID = self:uuid(),
        type = 130,
        wantsDedicatedSocket = true,
        clientTypeUUID = "1910A70F-DBC0-4242-AF95-115DB30604E1",
      },
    },
  })
end

function AirPlayControlClient:derive_channel_key(salt, info)
  assert(self.verifier and self.verifier.shared_secret, "AirPlay Pair-Verify shared secret is not available")
  return crypto_method(self.crypto, "hkdf_sha512")(salt, info, self.verifier.shared_secret)
end

function AirPlayControlClient:open_event_channel()
  assert(self.event_port, "AirPlay event port is required")
  local output_key = self:derive_channel_key("Events-Salt", "Events-Read-Encryption-Key")
  local input_key = self:derive_channel_key("Events-Salt", "Events-Write-Encryption-Key")
  self.event_channel = AirPlayEventChannelClient.new({
    host = self.host,
    port = self.event_port,
    output_key = output_key,
    input_key = input_key,
    crypto = self.crypto,
    on_connected = function()
      self:set_state("RTSP_RECORD")
      self:send_rtsp("RECORD", "")
    end,
    on_error = function(err)
      if self.on_error then self.on_error(err) end
    end,
  })
  return self.event_channel:connect()
end

function AirPlayControlClient:open_data_channel()
  assert(self.data_port, "AirPlay data port is required")
  assert(self.data_seed, "AirPlay data seed is required")
  local output_key = self:derive_channel_key("DataStream-Salt" .. tostring(self.data_seed), "DataStream-Output-Encryption-Key")
  local input_key = self:derive_channel_key("DataStream-Salt" .. tostring(self.data_seed), "DataStream-Input-Encryption-Key")
  self.data_channel = AirPlayDataChannelClient.new({
    host = self.host,
    port = self.data_port,
    output_key = output_key,
    input_key = input_key,
    crypto = self.crypto,
    client_id = self.credentials and self.credentials.client_id,
    on_connected = function()
      self:set_state("DATA_CHANNEL_ACTIVE")
      if self.on_tunnel_setup then
        self.on_tunnel_setup({
          event_port = self.event_port,
          data_port = self.data_port,
          seed = self.data_seed,
        })
      end
    end,
    on_activity = function(reason)
      if self.on_activity then self.on_activity(reason) end
    end,
    on_error = function(err)
      if self.on_error then self.on_error(err) end
    end,
  })
  return self.data_channel:connect()
end

function AirPlayControlClient:connect(host, port)
  self.host = host or self.host
  self.port = port or self.port or 7000
  assert(type(self.host) == "string" and self.host ~= "", "Apple TV address is required")
  assert(self.credentials and self.credentials.type == "HAP", "AirPlay HAP credentials are required")
  self.closed = false

  if self.connecting then
    Log.debug("AirPlay control TCP connect already in progress")
    return self
  end
  if self.connected and self.transport then
    Log.debug("AirPlay control TCP already connected")
    return self
  end
  if self.transport then
    self:on_connected(self.transport)
    return self
  end

  assert(has_c4() and C4.CreateTCPClient, "Control4 TCP client is not available")
  Log.debug("AirPlay control TCP connect requested: host=" .. tostring(self.host) ..
    " port=" .. tostring(self.port))
  local client
  self.connecting = true
  client = C4:CreateTCPClient()
    :OnConnect(function(tcp_client)
      Log.debug("AirPlay control TCP connected")
      Refused.note_connected(AirPlay, "AirPlay control")
      self:on_connected(tcp_client)
      tcp_client:ReadUpTo(4096)
    end)
    :OnRead(function(tcp_client, data)
      Log.debug("AirPlay control TCP read: bytes=" .. tostring(#(data or "")))
      local ok, err = pcall(function() self:receive(data or "") end)
      if not ok then
        Log.error("AirPlay control receive failed: " .. tostring(err))
        self:set_state("ERROR: " .. tostring(err))
        if self.on_error then self.on_error(err) end
        self:close()
        return
      end
      tcp_client:ReadUpTo(4096)
    end)
    :OnDisconnect(function(_, err_code, err_msg)
      Log.debug("AirPlay control TCP disconnected: code=" .. tostring(err_code) ..
        " message=" .. tostring(err_msg))
      self.transport = nil
      self.connecting = false
      self.connected = false
      self:set_state("DISCONNECTED")
      local on_disconnect = self.on_disconnect
      if not self.closed and on_disconnect then on_disconnect(err_msg or err_code) end
      if not self.closed then self:release_runtime_state(false) end
    end)
    :OnError(function(_, err_code, err_msg)
      if self.closed then return end
      -- Counter lives on AirPlay, not self: the monitor builds a fresh control
      -- client per retry.
      Refused.note_error(AirPlay, "AirPlay control", err_code, err_msg)
      self.transport = nil
      self.connecting = false
      self.connected = false
      self:set_state("ERROR: " .. tostring(err_code) .. " " .. tostring(err_msg))
      local on_error = self.on_error
      if on_error then on_error(err_msg or err_code) end
      self:close()
    end)
    :Connect(self.host, self.port)
  self.transport = client
  return self
end

function AirPlayControlClient:release_runtime_state(clear_callbacks)
  if self.event_channel and self.event_channel.close then
    self.event_channel:close()
  end
  self.event_channel = nil
  if self.data_channel and self.data_channel.close then
    self.data_channel:close()
  end
  self.data_channel = nil
  self.raw_buffer = ""
  self.http_buffer = ""
  self.verifier = nil
  if self.session then
    self.session.encrypted_buffer = ""
  end
  self.session = nil
  self.transport = nil
  self.connecting = false
  self.connected = false
  self.rtsp_session_id = nil
  self.rtsp_dacp_id = nil
  self.rtsp_active_remote = nil
  self.event_port = nil
  self.data_port = nil
  self.data_seed = nil
  self.pending_control_keys = nil
  if clear_callbacks then
    self.on_info = nil
    self.on_tunnel_setup = nil
    self.on_activity = nil
    self.on_error = nil
    self.on_disconnect = nil
    self.on_state = nil
    self.credentials = nil
    self.crypto = nil
  end
end

function AirPlayControlClient:close()
  self.closed = true
  if self.transport and self.transport.Close then
    self.transport:Close()
  elseif self.transport and self.transport.close then
    self.transport:close()
  end
  self:release_runtime_state(true)
end

function AirPlayControlClient:on_connected(transport)
  self.transport = transport
  self.connecting = false
  self.connected = true
  self:set_state("PAIR_VERIFY_M1")
  self.verifier = PairVerify.new(self.credentials, self.crypto)
  self:send_plain("POST", "/pair-verify", self.verifier:start_hap(), {
    ["User-Agent"] = "AirPlay/550.10",
    ["X-Apple-HKP"] = "3",
    ["Content-Type"] = "application/octet-stream",
  })
end

function AirPlayControlClient:receive(data)
  if self.session then
    local plaintext = self.session:decrypt(data)
    if plaintext ~= "" then
      self.http_buffer = self.http_buffer .. plaintext
      enforce_buffer_limit(self, "http_buffer", AirPlay.receive_buffer_max, "AirPlay control HTTP buffer")
      self:process_http_buffer(true)
    end
    return
  end

  self.raw_buffer = self.raw_buffer .. data
  enforce_buffer_limit(self, "raw_buffer", AirPlay.receive_buffer_max, "AirPlay control raw buffer")
  self:process_http_buffer(false)
end

function AirPlayControlClient:process_http_buffer(encrypted)
  local buffer_name = encrypted and "http_buffer" or "raw_buffer"
  while true do
    local response, rest = AirPlayHTTP.try_parse_response(self[buffer_name])
    if not response then
      if rest ~= nil then self[buffer_name] = rest end
      return
    end
    self[buffer_name] = rest
    if encrypted then
      self:handle_encrypted_response(response)
    else
      self:handle_plain_response(response)
    end
  end
end

function AirPlayControlClient:handle_plain_response(response)
  if self.state == "PAIR_VERIFY_M1" then
    Log.debug("AirPlay control Pair-Verify M2 response: code=" .. tostring(response.status) ..
      " body_len=" .. tostring(#response.body) ..
      " body_head=" .. Bytes.hex(response.body:sub(1, 32)))
    assert(response.status >= 200 and response.status < 300, "AirPlay Pair-Verify M2 HTTP " .. tostring(response.status))
    local next_body, keys = self.verifier:finish_hap(response.body)
    self.pending_control_keys = keys
    self:set_state("PAIR_VERIFY_M3")
    self:send_plain("POST", "/pair-verify", next_body, {
      ["User-Agent"] = "AirPlay/550.10",
      ["X-Apple-HKP"] = "3",
      ["Content-Type"] = "application/octet-stream",
    })
    return
  end

  if self.state == "PAIR_VERIFY_M3" then
    Log.debug("AirPlay control Pair-Verify M4 response: code=" .. tostring(response.status) ..
      " body_len=" .. tostring(#response.body) ..
      " body_head=" .. Bytes.hex(response.body:sub(1, 32)))
    assert(response.status >= 200 and response.status < 300, "AirPlay Pair-Verify M4 HTTP " .. tostring(response.status))
    self.session = HAPSession.new(self.pending_control_keys.output_key, self.pending_control_keys.input_key, self.crypto)
    if self.probe == "tunnel_setup" then
      self:set_state("RTSP_EVENT_SETUP")
      self:send_rtsp("SETUP", self:build_event_setup_plist())
    else
      self:set_state("ENCRYPTED_INFO")
      self:send_encrypted("GET", "/info", "", {
        ["User-Agent"] = "AirPlay/550.10",
        ["Accept"] = "application/x-apple-binary-plist",
      })
    end
    return
  end

  Log.debug("AirPlay control unexpected plain response: code=" .. tostring(response.status))
end

function AirPlayControlClient:handle_encrypted_response(response)
  if self.state == "RTSP_EVENT_SETUP" then
    Log.debug("AirPlay RTSP event SETUP response: code=" .. tostring(response.status) ..
      " body_len=" .. tostring(#response.body) ..
      " body_head=" .. Bytes.hex(response.body:sub(1, 32)))
    assert(response.status >= 200 and response.status < 300, "AirPlay event SETUP HTTP " .. tostring(response.status))
    local body = BPlist.decode(response.body)
    self.event_port = body.eventPort or body.event_port
    Log.debug("AirPlay RTSP event channel discovered: eventPort=" .. tostring(self.event_port))
    self:set_state("EVENT_CHANNEL_CONNECTING")
    self:open_event_channel()
    return
  end

  if self.state == "RTSP_RECORD" then
    Log.debug("AirPlay RTSP RECORD response: code=" .. tostring(response.status) ..
      " body_len=" .. tostring(#response.body))
    assert(response.status >= 200 and response.status < 300, "AirPlay RECORD HTTP " .. tostring(response.status))
    self:set_state("RTSP_DATA_SETUP")
    self:send_rtsp("SETUP", self:build_data_setup_plist())
    return
  end

  if self.state == "RTSP_DATA_SETUP" then
    Log.debug("AirPlay RTSP data SETUP response: code=" .. tostring(response.status) ..
      " body_len=" .. tostring(#response.body) ..
      " body_head=" .. Bytes.hex(response.body:sub(1, 32)))
    assert(response.status >= 200 and response.status < 300, "AirPlay data SETUP HTTP " .. tostring(response.status))
    local body = BPlist.decode(response.body)
    local stream = body.streams and body.streams[1] or {}
    self.data_port = stream.dataPort or stream.data_port
    Log.debug("AirPlay RTSP data channel discovered: dataPort=" .. tostring(self.data_port) ..
      " seed=" .. tostring(self.data_seed))
    self:set_state("DATA_CHANNEL_CONNECTING")
    self:open_data_channel()
    return
  end

  if self.state == "ENCRYPTED_INFO" then
    Log.debug("AirPlay encrypted /info response: code=" .. tostring(response.status) ..
      " content_type=" .. tostring(response.headers["content-type"] or response.headers["Content-Type"] or "") ..
      " body_len=" .. tostring(#response.body) ..
      " body_head=" .. Bytes.hex(response.body:sub(1, 32)))
    self:set_state("ENCRYPTED_INFO_COMPLETE")
    if self.on_info then
      self.on_info(response)
    end
    return
  end

  Log.debug("AirPlay control unexpected encrypted response in state=" .. tostring(self.state) ..
    " code=" .. tostring(response.status))
end

C4Driver = {
  pairing_target = nil,
}

function C4Driver.begin_pairing(target)
  assert(target == "companion", "invalid pairing target")
  C4Driver.pairing_target = target
  Log.debug("pairing PIN target set: " .. target)
end

function C4Driver.finish_pairing(target)
  if C4Driver.pairing_target == target then
    C4Driver.pairing_target = nil
  end
end

function C4Driver.ensure_crypto_provider()
  if not Crypto.provider then
    OpenSSLCrypto.install()
  end
  return Crypto.provider
end

function C4Driver.ensure_pairing_crypto_ready()
  C4Driver.ensure_crypto_provider()
  if Crypto.provider == OpenSSLCrypto and not OpenSSLCrypto.self_tested then
    Log.debug("pairing crypto preflight started")
    OpenSSLCrypto.self_test(Log.debug)
    Log.debug("pairing crypto preflight passed")
  end
end

function C4Driver.update_property(name, value)
  local str_value = tostring(value or "")
  if has_c4() and type(UpdateProperty) == "function" and type(Properties) == "table" then
    local ok, err = pcall(UpdateProperty, name, str_value)
    if not ok then
      Log.debug("UpdateProperty failed for " .. tostring(name) .. ": " .. tostring(err))
    end
  end
  if type(Properties) == "table" then
    Properties[name] = str_value
  end
end

function C4Driver.update_property_list(name, items)
  if has_c4() and C4.UpdatePropertyList then
    C4:UpdatePropertyList(name, table.concat(items or {}, ","))
  end
end

C4Driver.now_ms = clock_ms

function C4Driver.set_connection_state(value)
  C4Driver.set_companion_state(value)
end

function C4Driver.set_companion_state(value)
  Companion.state = value
  C4Driver.update_property("Connection State", value)
end

function C4Driver.set_airplay_monitor_state(value)
  AirPlay.monitor_state = value
end

local DRIVER_VARIABLES = {
  { "POWERED_ON", "BOOL" }, { "DISPLAY_STATE", "STRING" }, { "PLAY_STATE", "STRING" },
  { "CURRENT_APP", "STRING" }, { "CURRENT_APP_ID", "STRING" }, { "TITLE", "STRING" },
  { "ARTIST", "STRING" }, { "ALBUM", "STRING" }, { "SERIES", "STRING" }, { "CONNECTED", "BOOL" },
}
C4Driver.variables = {}

function C4Driver.set_variable(name, value)
  if type(value) == "boolean" then value = value and "1" or "0" end
  value = tostring(value or "")
  if C4Driver.variables[name] == value then return end
  C4Driver.variables[name] = value
  if C4Driver.variables_added and has_c4() and C4.SetVariable then
    pcall(C4.SetVariable, C4, name, value)
  end
end

-- AddVariable keeps an existing variable's old value across a driver reload.
function C4Driver.add_variables()
  if not (has_c4() and C4.AddVariable) then return end
  for _, entry in ipairs(DRIVER_VARIABLES) do
    local name, var_type = entry[1], entry[2]
    local value = C4Driver.variables[name] or (var_type == "BOOL" and "0" or "")
    pcall(C4.AddVariable, C4, name, value, var_type, true, false)
    if C4.SetVariable then pcall(C4.SetVariable, C4, name, value) end
  end
  C4Driver.variables_added = true
end

local function fire_event(name)
  if has_c4() and C4.FireEvent then
    pcall(C4.FireEvent, C4, name)
  end
end

local DISPLAY_STATES = { "Asleep", "Screensaver", "Awake", "Home Screen" }
local DISPLAY_EVENTS = { [2] = "Screensaver Started", [4] = "Home Screen Shown" }

-- The first report after a driver load is the starting point, not news.
-- Kept across reconnects so a wake from deep sleep still fires Powered On.
function C4Driver.set_attention_state(state)
  local display = DISPLAY_STATES[state]
  if not display or state == Companion.attention_state then return end
  local previous = Companion.attention_state
  Companion.attention_state = state
  C4Driver.update_property("Display State", display)
  C4Driver.set_variable("DISPLAY_STATE", display)
  C4Driver.set_variable("POWERED_ON", state ~= 1)
  if C4Driver.MSP then C4Driver.MSP.publish() end
  if previous == nil then return end
  if (previous == 1) ~= (state == 1) then
    fire_event(state == 1 and "Powered Off" or "Powered On")
  end
  if DISPLAY_EVENTS[state] then fire_event(DISPLAY_EVENTS[state]) end
end

function C4Driver.note_companion_session(state)
  local connected = state == "SESSION_ACTIVE"
  if connected == (Companion.session_connected == true) then return end
  Companion.session_connected = connected
  C4Driver.set_variable("CONNECTED", connected)
  if not connected then
    Companion.held_button = nil
    C4Driver.cancel_timer(Companion.hold_release_timer)
  end
  fire_event(connected and "Apple TV Connected" or "Apple TV Disconnected")
end

function C4Driver.publish_current_app()
  local app = Companion.current_app or {}
  C4Driver.update_property("Current App", Companion.render_current_app(Companion.current_app))
  C4Driver.set_variable("CURRENT_APP", app.name or "")
  C4Driver.set_variable("CURRENT_APP_ID", app.identifier or "")
  if app.identifier and app.identifier ~= Companion.announced_app then
    local first = Companion.announced_app == nil
    Companion.announced_app = app.identifier
    if not first then fire_event("App Changed") end
  end
  if C4Driver.MSP then C4Driver.MSP.publish() end
end

local NOW_PLAYING_FIELDS = { "title", "artist", "album", "series", "item_id", "artwork_url",
  "duration", "elapsed", "rate", "media_type" }
local PLAY_STATE_NAMES = { [0] = "Unknown", "Playing", "Paused", "Stopped", "Interrupted", "Seeking" }
local PROXY_PLAY_STATES = { "PLAY", "PAUSE", "STOP", "PAUSE", "PLAY" }
local PROXY_PLAY_EVENTS = { PLAY = "Playback Started", PAUSE = "Playback Paused", STOP = "Playback Stopped" }
-- The voice build installs as appleTV.c4z, so asset URLs follow the file name.
function C4Driver.asset_url(path)
  local name = "control4_apple_tv"
  if has_c4() and C4.GetDriverFileName then
    local ok, file = pcall(C4.GetDriverFileName, C4)
    if ok and type(file) == "string" and file ~= "" then name = file:gsub("%.c4z$", "") end
  end
  return "controller://driver/" .. name .. "/" .. path
end
local PLAYER_PROXY = 5001

local function send_to_player_proxy_binding(binding, command, params, ...)
  if has_c4() and C4.SendToProxy then
    pcall(C4.SendToProxy, C4, binding, command, params or {}, ...)
  end
end

local function send_to_player_proxy(command, params, ...)
  send_to_player_proxy_binding(PLAYER_PROXY, command, params, ...)
end

-- media_service build: Halo and iOS draw now playing (queue, room bar) only for
-- this proxy. Its hidden output feeds the App Switcher, whose HDMI out the
-- TV or receiver binds to, as in the Xbox driver.
local MSP = { proxy = PLAYER_PROXY, switch = 5002, switch_input = 1002, icon_queue = {},
  icon_queued = {}, icon_missing = {} }
C4Driver.MSP = MSP

function C4Driver.media_service()
  if not (has_c4() and C4.GetCapability) then return false end
  local ok, value = pcall(C4.GetCapability, C4, "apple_tv_media_service")
  return ok and string.upper(tostring(value or "")) == "TRUE"
end

local XML_ESCAPES = { ["<"] = "&lt;", [">"] = "&gt;", ["&"] = "&amp;", ['"'] = "&quot;", ["'"] = "&apos;" }
local XML_ENTITIES = { lt = "<", gt = ">", quot = '"', apos = "'", amp = "&" }

function MSP.escape(value)
  return (tostring(value or ""):gsub("[<>&\"']", XML_ESCAPES))
end

function MSP.tag(name, value)
  return "<" .. name .. ">" .. MSP.escape(value) .. "</" .. name .. ">"
end

function MSP.send_event(name, body, nav_id, room_id)
  send_to_player_proxy("SEND_EVENT", { NAVID = nav_id, ROOMS = room_id, NAME = name, EVTARGS = body or "" },
    "COMMAND")
end

function MSP.data_received(params, data)
  if params and params.NAVID and params.SEQ then
    send_to_player_proxy("DATA_RECEIVED", { NAVID = params.NAVID, SEQ = params.SEQ, DATA = data or "" })
  end
end

function MSP.nav_args(params)
  local args = {}
  for name, value in tostring(params and params.ARGS or ""):gmatch('<arg name="([^"]+)">(.-)</arg>') do
    args[name] = (value:gsub("&(%a+);", XML_ENTITIES))
  end
  return args
end

function MSP.proxy_id(binding)
  if not (has_c4() and C4.GetBoundConsumerDevices and C4.GetDeviceID) then return nil end
  local ok, consumers = pcall(function() return C4:GetBoundConsumerDevices(C4:GetDeviceID(), binding) end)
  local id = ok and type(consumers) == "table" and next(consumers) or nil
  return tonumber(id)
end

-- Director autobinds the hidden links only when it creates the proxies, so an
-- update from the media_player build leaves the Apple TV with no path to a room.
function MSP.link_switch()
  if not (C4Driver.media_service() and C4.Bind and C4.GetBoundProviderDevice) then return end
  local player, switch = MSP.proxy_id(MSP.proxy), MSP.proxy_id(MSP.switch)
  if not (player and switch) then
    Log.error("cannot link the Apple TV to its App Switcher: a proxy is missing")
    return
  end
  for _, link in ipairs({ { "video", 2002, MSP.switch_input }, { "audio", 4002, 3002 } }) do
    local name, output, input = link[1], link[2], link[3]
    local function linked()
      local ok, provider = pcall(C4.GetBoundProviderDevice, C4, switch, input)
      return ok and tonumber(provider) == player
    end
    if not linked() then
      local ok, err = pcall(C4.Bind, C4, player, output, switch, input, "HDMI")
      Log.output("App Switcher " .. name .. " link: " ..
        (not ok and "failed, " .. tostring(err) or linked() and "connected" or "requested, not confirmed yet"))
    end
  end
end

function MSP.is_own_device(device_id)
  device_id = tonumber(device_id)
  return device_id ~= nil and device_id ~= 0 and
    (device_id == MSP.proxy_id(MSP.proxy) or device_id == MSP.proxy_id(MSP.switch))
end

function MSP.rooms_watching()
  local rooms = {}
  for room_id, device_id in pairs(C4MiniApps.room_sources or {}) do
    if MSP.is_own_device(device_id) then rooms[#rooms + 1] = tonumber(room_id) or room_id end
  end
  table.sort(rooms, function(a, b) return tostring(a) < tostring(b) end)
  return rooms
end

function MSP.icons()
  Driver.state = Driver.state or {}
  Driver.state.app_icons = Driver.state.app_icons or {}
  return Driver.state.app_icons
end

function MSP.fallback_art()
  return C4Driver.asset_url("icons/device/experience_512.png")
end

function MSP.now_playing()
  local app = Companion.current_app or {}
  local app_name = app.name or ""
  local app_art = app.identifier and MSP.icons()[app.identifier] or MSP.fallback_art()
  if Companion.attention_state == 1 then
    return { title = "Apple TV is asleep", subtitle = "", album = "", app = "", image = MSP.fallback_art() }
  end
  local now_playing = Companion.now_playing or {}
  if Companion.playback_state ~= 3 and now_playing.title and now_playing.title ~= "" then
    return { title = now_playing.title, subtitle = now_playing.artist or now_playing.series or app_name,
      album = now_playing.album or "", app = app_name, image = now_playing.artwork_url or app_art }
  end
  return { title = app_name ~= "" and app_name or "Apple TV", subtitle = app_name ~= "" and "Apple TV" or "",
    album = "", app = app_name, image = app_art }
end

-- The Now Playing screen reads its art from the queue item's ImageUrl.
function MSP.publish_queue(np, nav_id, room_id)
  local item = "<item>" .. MSP.tag("id", 1) .. MSP.tag("mediatype", "music") .. MSP.tag("Title", np.title) ..
    MSP.tag("SubTitle", np.subtitle) .. MSP.tag("ImageUrl", np.image) ..
    '<image_list width="512" height="512">' .. MSP.escape(np.image) .. "</image_list></item>"
  MSP.send_event("QueueChanged", MSP.tag("NowPlayingIndex", 1) .. "<List>" .. item .. "</List>" ..
    "<NowPlaying><can_shuffle>false</can_shuffle><can_repeat>false</can_repeat></NowPlaying>", nav_id, room_id)
end

function MSP.publish_dashboard()
  local playing = Companion.proxy_play_state == "PLAY"
  MSP.send_event("DashboardChanged", MSP.tag("Items", playing and "SkipRev Pause SkipFwd" or "SkipRev Play SkipFwd"))
end

function MSP.room_bar(np, room_id)
  local info = { LINE1 = np.title, LINE2 = np.subtitle ~= np.title and np.subtitle or "", LINE3 = np.album,
    LINE4 = "", TITLE = np.title, ARTIST = np.subtitle, ALBUM = np.album, GENRE = np.app, MERGE = "False",
    IMAGEURL = (has_c4() and C4.Base64Encode) and C4:Base64Encode(np.image) or np.image,
    ROOMID = room_id and tostring(room_id) or nil }
  send_to_player_proxy("UPDATE_MEDIA_INFO", info, "COMMAND", true)
end

function MSP.publish_room_bars(np)
  MSP.room_bar(np)
  for _, room_id in ipairs(MSP.rooms_watching()) do MSP.room_bar(np, room_id) end
end

function MSP.publish(force)
  if not C4Driver.media_service() then return end
  local np = MSP.now_playing()
  local key = table.concat({ np.title, np.subtitle, np.image, tostring(Companion.proxy_play_state) }, "\n")
  if key == MSP.key and not force then return end
  MSP.key = key
  MSP.publish_room_bars(np)
  MSP.publish_queue(np)
  MSP.publish_dashboard()
end

function MSP.room_source_changed(room_id, device_id)
  if C4Driver.media_service() and MSP.is_own_device(device_id) then
    MSP.room_bar(MSP.now_playing(), room_id)
  end
end

-- Opening an app from a room's screen also switches that room to the Apple TV.
function MSP.put_room_on_device(room_id)
  room_id = tonumber(room_id)
  local own = MSP.proxy_id(MSP.proxy)
  if not (room_id and room_id ~= 0 and own and has_c4() and C4.SendToDevice) then return end
  local current = (C4MiniApps.room_sources or {})[room_id]
  if C4.GetDeviceVariable then
    local ok, value = pcall(function() return C4:GetDeviceVariable(room_id, 1000) end)
    if ok then current = tonumber(value) end
  end
  if MSP.is_own_device(current) then return end
  Log.debug("room " .. room_id .. " to the Apple TV, to open an app")
  C4:SendToDevice(room_id, "SELECT_VIDEO_DEVICE", { deviceid = own })
end

-- App icons come from the App Store lookup; Apple's own apps aren't listed.
function MSP.artwork(data, field)
  local url = tostring(data or ""):match('"' .. field .. '"%s*:%s*"([^"]+)"')
  return url and (url:gsub("\\/", "/"):gsub("%d+x%d+bb", "300x300bb"))
end

function MSP.lookup_icon(bundle_id, done)
  local function get(query, field, otherwise)
    local ok = pcall(C4.urlGet, C4, "https://itunes.apple.com/lookup?bundleId=" .. bundle_id .. query, {}, false,
      function(_, data, code)
        local url = tonumber(code) == 200 and MSP.artwork(data, field)
        if url then return done(url) end
        if otherwise then return otherwise() end
        done(nil)
      end)
    if not ok then done(nil) end
  end
  get("", "artworkUrl512", function() get("&entity=tvSoftware", "artworkUrl100") end)
end

function MSP.next_icon()
  if MSP.icon_busy then return end
  local bundle_id = table.remove(MSP.icon_queue, 1)
  if not bundle_id then
    if MSP.icons_changed then
      MSP.icons_changed = nil
      Storage.save(Driver.state)
    end
    return
  end
  MSP.icon_queued[bundle_id] = nil
  MSP.icon_busy = true
  MSP.lookup_icon(bundle_id, function(url)
    MSP.icon_busy = false
    if url then
      MSP.icons()[bundle_id] = url
      MSP.icons_changed = true
    else
      MSP.icon_missing[bundle_id] = true
    end
    MSP.next_icon()
  end)
end

function MSP.fetch_icons(rows)
  if not (has_c4() and C4.urlGet) then return end
  local icons = MSP.icons()
  for _, app in ipairs(rows or {}) do
    local id = app.identifier
    if type(id) == "string" and id:match("^[%w_-]+%.[%w._-]+$") and not icons[id] and not MSP.icon_missing[id]
        and not MSP.icon_queued[id] then
      MSP.icon_queued[id] = true
      MSP.icon_queue[#MSP.icon_queue + 1] = id
    end
  end
  MSP.next_icon()
end

function MSP.browse_list()
  local rows = Companion.app_list_rows or {}
  local items = {}
  for _, app in ipairs(rows) do
    local icon = MSP.icons()[app.identifier] or MSP.fallback_art()
    items[#items + 1] = "<item>" .. MSP.tag("id", app.identifier) .. MSP.tag("title", app.name) ..
      MSP.tag("default_action", "OpenApp") .. '<image_list width="300" height="300">' .. MSP.escape(icon) ..
      "</image_list></item>"
  end
  if #items == 0 then
    pcall(C4Driver.refresh_app_list)
    items[1] = "<item>" .. MSP.tag("title", "No apps yet") ..
      MSP.tag("subtitle", "The list loads once the Apple TV is paired and awake") .. "</item>"
  end
  MSP.fetch_icons(rows)
  return "<List>" .. table.concat(items) .. "</List>"
end

local MSP_QUIET = { GetSettings = true, GetSearchFilters = true, DESTROY_NAV = true, DEVICE_DESELECTED = true,
  CAPABILITIES_CHANGED = true, AV_BINDINGS_CHANGED = true, PROXY_NAME = true, DEFAULT_ROOM = true }

function MSP.room_selected()
  if not Companion.client or Companion.client.state == "DISCONNECTED" then pcall(C4Driver.connect_companion) end
  pcall(C4Driver.ensure_airplay_monitor_for_room, "room selected")
end

-- Navigator requests, then remote keys through the shared proxy handler.
function MSP.proxy_command(command, params, args)
  params = params or {}
  if command == "Browse" then
    MSP.data_received(params, MSP.browse_list())
  elseif command == "OpenApp" then
    local id = (args or {}).id or MSP.nav_args(params).id
    MSP.data_received(params, "")
    if id and id ~= "" then
      MSP.put_room_on_device(params.ROOMID)
      C4Driver.launch_app(id)
    end
  elseif command == "GetDashboard" then
    MSP.data_received(params, "")
    MSP.publish_dashboard()
  elseif command == "GetQueue" then
    MSP.data_received(params, "")
    MSP.publish(true)
    MSP.publish_queue(MSP.now_playing(), params.NAVID, params.ROOMID)
  elseif command == "DEVICE_SELECTED" or command == "SELECT_SOURCE" then
    MSP.data_received(params, "")
    MSP.room_selected()
    MSP.publish(true)
  elseif MSP_QUIET[command] then
    MSP.data_received(params, "")
  else
    local result = C4MiniApps.handle_proxy_command(MSP.proxy, command, params)
    MSP.data_received(params, "")
    return result
  end
end

function MSP.switch_command(command, params)
  params = params or {}
  if command == "SET_INPUT" then
    send_to_player_proxy_binding(MSP.switch, "INPUT_OUTPUT_CHANGED", { INPUT = params.INPUT, OUTPUT = params.OUTPUT })
    if tonumber(params.INPUT) == MSP.switch_input then
      MSP.room_selected()
      MSP.publish(true)
      return nil
    end
  end
  return C4MiniApps.handle_proxy_command(MSP.switch, command, params)
end

-- Navigators (tested on Halo and iOS) don't draw media info for a media_player
-- device; it is sent anyway for UIs that might.
function C4Driver.publish_now_playing()
  local media_service = C4Driver.media_service()
  if media_service then MSP.publish() end
  local now_playing = Companion.now_playing or {}
  C4Driver.update_property("Now Playing", Companion.render_now_playing(now_playing))
  if Companion.playback_state == 3 then now_playing = {} end
  C4Driver.set_variable("TITLE", now_playing.title)
  C4Driver.set_variable("ARTIST", now_playing.artist)
  C4Driver.set_variable("ALBUM", now_playing.album)
  C4Driver.set_variable("SERIES", now_playing.series)
  local title = now_playing.title or ""
  local info = { TITLE = title, ARTIST = "", ALBUM = "", GENRE = "", IMAGEURL = "" }
  if title ~= "" then
    info.ARTIST = now_playing.artist or now_playing.series or ""
    info.ALBUM = now_playing.album or ""
    info.GENRE = Companion.current_app and Companion.current_app.name or ""
    info.IMAGEURL = now_playing.artwork_url or C4Driver.asset_url("icons/device/experience_512.png")
  end
  local key = table.concat({ info.TITLE, info.ARTIST, info.ALBUM, info.GENRE, info.IMAGEURL }, "\n")
  if key == Companion.media_info_key then return end
  Companion.media_info_key = key
  if not media_service then send_to_player_proxy("UPDATE_MEDIA_INFO", info, "COMMAND", true) end
  local item = title .. "\n" .. info.ARTIST
  if title ~= "" and item ~= Companion.announced_item then
    Companion.announced_item = item
    fire_event("Now Playing Changed")
  end
end

-- MRP PlaybackState: Unknown is not news, Interrupted reads as paused
function C4Driver.set_playback_state(state)
  if state == 0 or state == Companion.playback_state then return end
  local stop_changed = (state == 3) ~= (Companion.playback_state == 3)
  Companion.playback_state = state
  C4Driver.update_property("Play State", PLAY_STATE_NAMES[state] or tostring(state))
  C4Driver.set_variable("PLAY_STATE", PLAY_STATE_NAMES[state] or tostring(state))
  local proxy_state = PROXY_PLAY_STATES[state] or "STOP"
  if proxy_state ~= Companion.proxy_play_state then
    Companion.proxy_play_state = proxy_state
    if C4Driver.media_service() then MSP.publish() else send_to_player_proxy(proxy_state) end
    fire_event(PROXY_PLAY_EVENTS[proxy_state])
  end
  if stop_changed then C4Driver.publish_now_playing() end
end

-- Halo push-to-talk. AppleBridge creates the appled HAP remote, and Voice
-- Coordinator the appletv voice target, only for appleTV.c4z devices that
-- declare push-to-talk. The voice build is that file; this one never is.
local Voice = {
  selector_property = "Apple TV Selector",
  status_property = "Voice Status",
  status_variable = "AppleTV Status",
  not_activated = "Not Activated [0]",
  ptt_url = "",
  available = {},
}

function Voice.enabled()
  if not (has_c4() and C4.GetCapability) then return false end
  local ok, value = pcall(C4.GetCapability, C4, "push-to-talk")
  return ok and string.upper(tostring(value or "")) == "TRUE"
end

function Voice.bridge_id()
  if not (has_c4() and C4.GetDevicesByC4iName) then return nil end
  local ok, devices = pcall(C4.GetDevicesByC4iName, C4, "AppleBridge.c4z")
  return ok and type(devices) == "table" and tonumber((next(devices))) or nil
end

-- PersistData is shared with the native driver this build replaces, so its
-- CurAppleTV selection carries over.
function Voice.saved_selection()
  return type(PersistData) == "table" and PersistData.CurAppleTV or nil
end

function Voice.activate(selection)
  if not Voice.enabled() or not selection or selection == "" then return end
  if type(PersistData) == "table" then PersistData.CurAppleTV = selection end
  local bridge = Voice.bridge_id()
  if not bridge then
    C4Driver.update_property(Voice.status_property, "AppleBridge is not in the project")
    return
  end
  Log.debug("voice: activating " .. selection .. " through AppleBridge " .. bridge)
  C4:SendToDevice(bridge, "ACTIVATE", { REMOTE = selection, ID = C4:GetDeviceID() })
end

-- Voice Coordinator 141+ lists an Apple TV as a target only once its
-- "AppleTV Status" variable, which the native driver keeps, says activated.
function Voice.activation_status()
  return Voice.ptt_url ~= "" and "Remote Activated: IP Control Enabled" or "Not Activated: No IR Configured"
end

function Voice.set_ptt_url(url)
  Voice.ptt_url = url or ""
  if type(PersistData) == "table" then PersistData.PTT_URL = Voice.ptt_url end
  send_to_player_proxy("SET_PTT_URL", { URL = Voice.ptt_url, Protocol = "Control4" })
  C4Driver.update_property(Voice.status_property, Voice.ptt_url ~= "" and "Active" or "Not Active")
  if Voice.status_added and C4.SetVariable then
    pcall(C4.SetVariable, C4, Voice.status_variable, Voice.activation_status())
  end
end

function Voice.init()
  if not Voice.enabled() then return end
  if C4.AddVariable then
    pcall(C4.AddVariable, C4, Voice.status_variable, Voice.activation_status(), "STRING", true, false)
    Voice.status_added = true
  end
  -- AppleBridge only resends ACTIVE on its next status, so restore the URL
  -- a driver update would otherwise lose.
  local saved_url = type(PersistData) == "table" and PersistData.PTT_URL or ""
  if saved_url ~= "" then Voice.set_ptt_url(saved_url) end
  Voice.activate((Properties and Properties[Voice.selector_property] ~= "" and
    Properties[Voice.selector_property]) or Voice.saved_selection())
end

function Voice.on_active(params)
  Voice.set_ptt_url(params.URL)
  local name = Voice.available[tostring(params.ID or "")]
  if name then
    C4Driver.update_property(Voice.selector_property, name .. " [" .. tostring(params.ID) .. "]")
  end
end

-- params maps HomeKit remote identifiers to Apple TV names.
function Voice.on_available_changed(params)
  Voice.available = {}
  local items = {}
  for id, name in pairs(params or {}) do
    Voice.available[tostring(id)] = tostring(name)
    items[#items + 1] = tostring(name) .. " [" .. tostring(id) .. "]"
  end
  table.sort(items)
  table.insert(items, 1, Voice.not_activated)
  C4Driver.update_property_list(Voice.selector_property, items)
  local saved = Voice.saved_selection()
  for _, item in ipairs(items) do
    if saved and item == saved then
      C4Driver.update_property(Voice.selector_property, saved)
      Voice.activate(saved)
    end
  end
end

function Voice.target_config()
  return Voice.enabled() and Voice.ptt_url or ""
end

C4Driver.Voice = Voice

function C4Driver.publish_app_list()
  local rows = Companion.app_list_rows or {}
  C4Driver.update_property_list("Launch App", Companion.app_selector_items(rows))
end

function C4Driver.print_app_list()
  local rows = Companion.app_list_rows or {}
  if #rows == 0 then
    Log.output("App List: empty. Run Refresh App List first.")
    return false, "app list is empty"
  end
  Log.output("App List (" .. tostring(#rows) .. " apps)")
  for _, row in ipairs(rows) do
    Log.output("  " .. tostring(row.name or row.identifier or "") ..
      " | " .. tostring(row.identifier or ""))
  end
  return true
end

function C4Driver.handle_companion_message(message)
  local changed = Companion.update_from_message(message)
  if not changed then
    return
  end

  Driver.state = Driver.state or {}
  if changed.app_list then
    Driver.state.app_list = Companion.app_list
    Storage.save(Driver.state)
    C4Driver.publish_app_list()
    C4MiniApps.retry_pending_launch()
  end
  if changed.current_app then
    C4Driver.publish_current_app()
  end
  if changed.observed_app then
    C4Driver.note_current_app_observed(changed.observed_app)
  end
  if changed.now_playing then
    C4Driver.publish_now_playing()
  end
  if changed.attention then
    C4Driver.set_attention_state(changed.attention)
  end
end

function C4Driver.handle_airplay_mrp_update(update)
  if type(update) ~= "table" then
    return
  end
  if update.app_bundle or update.app_name then
    local identifier = update.app_bundle or update.app_name
    local changed_app = not Companion.current_app or Companion.current_app.identifier ~= identifier
    Companion.current_app = {
      identifier = identifier,
      name = Companion.app_name_for_bundle(identifier) or update.app_name or identifier,
    }
    C4Driver.publish_current_app()
    C4Driver.note_current_app_observed(identifier)
    if changed_app and not (update.title or update.artist or update.album) then
      Companion.now_playing = {}
      C4Driver.publish_now_playing()
    end
  end
  local current = Companion.now_playing or {}
  if update.partial then
    if update.item_id == nil or current.item_id == nil or update.item_id == current.item_id then
      for _, field in ipairs(NOW_PLAYING_FIELDS) do
        if update[field] ~= nil then current[field] = update[field] end
      end
      Companion.now_playing = current
      C4Driver.publish_now_playing()
    end
  elseif update.title or update.artist or update.album then
    local now_playing = {}
    for _, field in ipairs(NOW_PLAYING_FIELDS) do now_playing[field] = update[field] end
    -- a state update for the same item can omit the artwork it announced
    if update.item_id and update.item_id == current.item_id then
      now_playing.artwork_url = now_playing.artwork_url or current.artwork_url
    end
    Companion.now_playing = now_playing
    C4Driver.publish_now_playing()
  end
  if update.playback_state ~= nil then
    C4Driver.set_playback_state(update.playback_state)
  end
end

function C4Driver.launch_app(bundle_id_or_url)
  if Companion.credentials or (Driver.state and Driver.state.companion_credentials) then
    C4Driver.ensure_companion_client()
  end
  C4Driver.ensure_airplay_monitor_for_room("launch app")
  return C4Driver.start_launch(bundle_id_or_url)
end

-- Scoped to the issuing session generation so a confirmed launch never fires
-- again over an app the user switched to out-of-band.
function C4Driver.start_launch(target)
  C4Driver.cancel_menu_tap_on_select("app launch")
  C4Driver.drop_deferred_launch("newer launch")
  Companion.launch.pending = {
    target = target,
    attempts = 1,
    generation = Companion.session_generation or 0,
    confirmed = false,
  }
  Log.debug(string.format("launch start: target=%s attempt=1/%d gen=%d",
    tostring(target), Companion.launch.max_attempts, Companion.launch.pending.generation))
  local request, frame = C4Driver.send_launch(target)
  C4Driver.arm_launch_confirm()
  return request, frame
end

function C4Driver.companion_ready_for_commands()
  local client = Companion.client
  return (client and client.is_ready_for_commands and client:is_ready_for_commands()) and true or false
end

-- Waking the Apple TV is what makes its session available, so the launch that
-- causes the reconnect has nothing to send on until that reconnect lands.
function C4Driver.defer_launch(target)
  Companion.launch.deferred = { target = target, at_ms = C4Driver.now_ms() }
  Log.debug("launch deferred until the Companion session is ready: target=" .. tostring(target))
end

function C4Driver.drop_deferred_launch(reason)
  if not Companion.launch.deferred then return false end
  Log.debug("deferred launch dropped (" .. tostring(reason or "superseded") .. "): target=" ..
    tostring(Companion.launch.deferred.target))
  Companion.launch.deferred = nil
  return true
end

function C4Driver.flush_deferred_launch()
  local deferred = Companion.launch.deferred
  if not deferred then return false end
  Companion.launch.deferred = nil

  local age = C4Driver.now_ms() - (deferred.at_ms or 0)
  if age < 0 or age > Companion.launch.defer_window_ms then
    Log.debug("deferred launch dropped as stale: target=" .. tostring(deferred.target) ..
      " age=" .. tostring(age) .. "ms")
    return false
  end

  Log.debug("re-issuing deferred launch now that the session is ready: target=" ..
    tostring(deferred.target))
  C4Driver.start_launch(deferred.target)
  return true
end

-- A sleeping Apple TV acks _launchApp without bringing the app up. WAKE is not
-- a navigation event, so unlike MENU it cannot back out of the opening app.
function C4Driver.wake_before_launch()
  if not C4Driver.companion_ready_for_commands() then
    return false
  end
  Log.debug("sending WAKE before launch")
  Companion.button_action("WAKE", nil, { priority = true, no_queue = true })
  return true
end

function C4Driver.send_launch(target)
  if not C4Driver.companion_ready_for_commands() then
    C4Driver.defer_launch(target)
  end
  C4Driver.wake_before_launch()
  return Companion.launch_app(target, {
    no_queue = true,
    on_response = function()
      C4Driver.confirm_launch(target, "ack")
    end,
    on_error = function(message)
      C4Driver.on_launch_error(target, message and message._em)
    end,
  })
end

function C4Driver.arm_launch_confirm()
  local pending = Companion.launch.pending
  if not pending then return end
  C4Driver.cancel_timer(Companion.launch.timer)
  if not (has_c4() and type(SetTimer) == "function") then return end
  local generation, attempt = pending.generation, pending.attempts
  local ok, err = pcall(SetTimer, Companion.launch.timer, Companion.launch.confirm_timeout_ms, function()
    C4Driver.on_launch_timeout(generation, attempt)
  end)
  if not ok then
    Log.debug("launch confirm timer unavailable: " .. tostring(err))
  end
end

function C4Driver.on_launch_timeout(generation, attempt)
  local pending = Companion.launch.pending
  if not pending or pending.confirmed then return end
  -- Ignore a timer left over from a superseded attempt.
  if pending.generation ~= generation or pending.attempts ~= attempt then return end
  if (Companion.session_generation or 0) ~= generation then
    return C4Driver.reset_launch("session changed before confirm")
  end
  Log.debug("launch unconfirmed within " .. tostring(Companion.launch.confirm_timeout_ms) ..
    "ms: target=" .. tostring(pending.target))
  C4Driver.retry_launch("timeout")
end

function C4Driver.on_launch_error(target, err_message)
  local pending = Companion.launch.pending
  if not pending or pending.confirmed or pending.target ~= target then return end
  Log.debug("launch rejected by Apple TV: target=" .. tostring(target) ..
    " error=" .. tostring(err_message))
  C4Driver.retry_launch("error")
end

function C4Driver.confirm_launch(target, reason)
  local pending = Companion.launch.pending
  if not pending or pending.confirmed or pending.target ~= target then return end
  pending.confirmed = true
  Log.debug("launch confirmed (" .. tostring(reason) .. "): target=" .. tostring(target))
  -- Publish "Current App" only now that we have evidence the launch took (an
  -- ack, or a foreground event). The foreground path has already set current_app
  -- to the same value; re-affirming it here covers ack-first confirmation.
  Companion.set_current_app(target)
  C4Driver.publish_current_app()
  C4Driver.reset_launch("confirmed")
end

function C4Driver.retry_launch(reason)
  local pending = Companion.launch.pending
  if not pending or pending.confirmed then return end
  if pending.attempts >= Companion.launch.max_attempts then
    Log.debug(string.format("launch giving up after %d attempt(s) (%s): target=%s",
      pending.attempts, tostring(reason), tostring(pending.target)))
    return C4Driver.reset_launch("exhausted")
  end
  pending.attempts = pending.attempts + 1
  Log.debug(string.format("launch retry %d/%d (%s): target=%s",
    pending.attempts, Companion.launch.max_attempts, tostring(reason), tostring(pending.target)))
  C4Driver.send_launch(pending.target)
  C4Driver.arm_launch_confirm()
end

function C4Driver.reset_launch(reason)
  if Companion.launch.pending then
    Log.debug("launch tracking cleared (" .. tostring(reason) .. "): target=" ..
      tostring(Companion.launch.pending.target))
  end
  Companion.launch.pending = nil
  C4Driver.cancel_timer(Companion.launch.timer)
end

function C4Driver.note_current_app_observed(observed_identifier)
  local pending = Companion.launch.pending
  if not pending or pending.confirmed then return end
  if not observed_identifier or observed_identifier == "" then return end
  if observed_identifier == pending.target then
    C4Driver.confirm_launch(pending.target, "foreground")
  else
    -- A foreground report for an app we did not launch means the user moved on
    -- out-of-band (voice, remote). Abandon rather than retry over their choice.
    Log.debug("launch superseded by external app change: pending=" ..
      tostring(pending.target) .. " observed=" .. tostring(observed_identifier))
    C4Driver.reset_launch("superseded")
  end
end

function C4Driver.refresh_app_list()
  if Companion.credentials or (Driver.state and Driver.state.companion_credentials) then
    C4Driver.ensure_companion_client()
  end
  C4Driver.ensure_airplay_monitor_for_room("refresh app list")
  return Companion.fetch_apps()
end


function C4Driver.airplay_monitor_retry_delay_ms()
  local attempts = AirPlay.monitor_retry_attempts or 0
  local delay = AirPlay.monitor_retry_ms
  for _ = 2, attempts do
    delay = delay * 2
    if delay >= AirPlay.monitor_retry_max_ms then
      return AirPlay.monitor_retry_max_ms
    end
  end
  return math.min(delay, AirPlay.monitor_retry_max_ms)
end

-- Leaves the attempt counter alone: a tunnel that comes up and drops seconds
-- later must not reset the backoff, or it never converges.
function C4Driver.airplay_monitor_connected()
  C4Driver.cancel_timer("AppleTV_airplay_monitor_retry")
  C4Driver.cancel_timer("AppleTV_airplay_monitor_start_watchdog")
end

function C4Driver.airplay_monitor_retry_succeeded()
  AirPlay.monitor_retry_attempts = 0
  AirPlay.monitor_stall_logged = false
  C4Driver.airplay_monitor_connected()
end

-- Every other path out of a start attempt is callback-driven; if none arrives,
-- this is the only thing that gets the monitor moving again.
function C4Driver.schedule_airplay_monitor_start_watchdog()
  if not (has_c4() and type(SetTimer) == "function") then return end
  C4Driver.cancel_timer("AppleTV_airplay_monitor_start_watchdog")
  local ok, err = pcall(SetTimer, "AppleTV_airplay_monitor_start_watchdog",
    AirPlay.monitor_start_timeout_ms, function()
      if not AirPlay.monitor_enabled then return end
      if AirPlay.monitor_state == "ACTIVE" then return end
      -- An Apple TV that is off stalls every start attempt, so report the
      -- transition once rather than every timeout.
      local message = "AirPlay monitor start stalled in state " ..
        tostring(AirPlay.monitor_state) .. "; retrying"
      if AirPlay.monitor_stall_logged then
        Log.debug(message)
      else
        AirPlay.monitor_stall_logged = true
        Log.error(message)
      end
      C4Driver.schedule_airplay_monitor_retry("start stalled")
    end)
  if not ok then
    Log.debug("AirPlay monitor start watchdog unavailable: " .. tostring(err))
  end
end

function C4Driver.schedule_airplay_monitor_retry(reason)
  if not AirPlay.monitor_enabled then return end
  C4Driver.cancel_timer("AppleTV_airplay_monitor_watchdog")
  C4Driver.cancel_timer("AppleTV_airplay_monitor_start_watchdog")
  if not (has_c4() and type(SetTimer) == "function") then return end
  C4Driver.cancel_timer("AppleTV_airplay_monitor_retry")
  AirPlay.monitor_retry_attempts = (AirPlay.monitor_retry_attempts or 0) + 1
  local delay = C4Driver.airplay_monitor_retry_delay_ms()
  Log.debug("AirPlay monitor retry scheduled: " .. tostring(reason or "unknown") ..
    " in " .. tostring(delay) .. "ms (attempt " .. tostring(AirPlay.monitor_retry_attempts) .. ")")
  local ok, err = pcall(SetTimer, "AppleTV_airplay_monitor_retry", delay, function()
    if AirPlay.monitor_enabled then
      C4Driver.start_airplay_monitor("retry")
    end
  end)
  if not ok then
    Log.debug("AirPlay monitor retry timer unavailable: " .. tostring(err))
  end
end

C4Driver.menu_tap_property = "Send Menu Tap on ON"

function C4Driver.menu_tap_on_select_enabled()
  local configured = Properties and Properties[C4Driver.menu_tap_property]
  return tostring(configured or "False") == "True"
end

-- Off by default: on an awake Apple TV the tap is a real navigation event.
function C4Driver.request_menu_tap_on_select()
  if not C4Driver.menu_tap_on_select_enabled() then return false end
  local now = C4Driver.now_ms()
  local last = Companion.menu_tap_last_at_ms
  if last and (now - last) >= 0 and (now - last) < (Companion.menu_tap_debounce_ms or 0) then
    Log.debug("Menu tap on select suppressed: duplicate ON")
    return false
  end
  Companion.menu_tap_last_at_ms = now
  Companion.menu_tap_on_select_pending = true
  C4Driver.arm_menu_tap_on_select()
  return true
end

-- Held so a launch can cancel it: ON arrives ~9ms before the SET_INPUT that
-- carries the launch, and an immediate tap backs out of the opening app.
function C4Driver.arm_menu_tap_on_select()
  if not (has_c4() and type(SetTimer) == "function") then
    return C4Driver.flush_menu_tap_on_select()
  end
  C4Driver.cancel_timer(Companion.menu_tap_timer)
  local ok, err = pcall(SetTimer, Companion.menu_tap_timer, Companion.menu_tap_grace_ms, function()
    C4Driver.flush_menu_tap_on_select()
  end)
  if not ok then
    Log.debug("Menu tap grace timer unavailable: " .. tostring(err))
    return C4Driver.flush_menu_tap_on_select()
  end
  return false
end

function C4Driver.flush_menu_tap_on_select()
  if not Companion.menu_tap_on_select_pending then return false end
  local client = Companion.client
  if not (client and client.is_ready_for_commands and client:is_ready_for_commands()) then
    return false
  end
  Companion.menu_tap_on_select_pending = false
  C4Driver.cancel_timer(Companion.menu_tap_timer)
  Log.debug("sending Menu tap on device select")
  Companion.button_action("MENU", nil, { priority = true })
  return true
end

function C4Driver.cancel_menu_tap_on_select(reason)
  C4Driver.cancel_timer(Companion.menu_tap_timer)
  if not Companion.menu_tap_on_select_pending then return false end
  Companion.menu_tap_on_select_pending = false
  Log.debug("pending Menu tap on select dropped: " .. tostring(reason or "deselected"))
  return true
end

function C4Driver.ensure_airplay_monitor_for_room(reason)
  if AirPlay.monitor_enabled then
    -- Room activity means the Apple TV is awake, so drop back to the floor
    -- delay. Guarded on attempts > 1 so button presses cannot starve the retry.
    if AirPlay.monitor_state ~= "ACTIVE" and (AirPlay.monitor_retry_attempts or 0) > 1 then
      AirPlay.monitor_retry_attempts = 0
      C4Driver.schedule_airplay_monitor_retry(reason or "room activity")
    end
    return
  end
  if not (AirPlay.credentials or (Driver.state and Driver.state.airplay_credentials)) then
    return
  end
  C4Driver.schedule_airplay_monitor_start(reason or "room active")
end

function C4Driver.mark_airplay_monitor_activity(reason)
  AirPlay.monitor_last_activity_ms = C4Driver.now_ms()
  if AirPlay.monitor_state ~= "ACTIVE" then
    C4Driver.set_airplay_monitor_state("ACTIVE")
  end
  if reason and reason ~= "" and reason ~= "read" then
    Log.debug("AirPlay monitor activity: " .. tostring(reason))
  end
end

function C4Driver.schedule_airplay_monitor_watchdog()
  if not AirPlay.monitor_enabled then return end
  if not (has_c4() and type(SetTimer) == "function") then return end
  C4Driver.cancel_timer("AppleTV_airplay_monitor_watchdog")
  local ok, err = pcall(SetTimer, "AppleTV_airplay_monitor_watchdog", AirPlay.monitor_heartbeat_ms, function()
    C4Driver.check_airplay_monitor_watchdog()
  end)
  if not ok then
    Log.debug("AirPlay monitor watchdog timer unavailable: " .. tostring(err))
  end
end

function C4Driver.check_airplay_monitor_watchdog()
  if not AirPlay.monitor_enabled then return end
  local client = AirPlay.control_client
  local data_channel = client and client.data_channel
  if not data_channel or not data_channel.transport then
    C4Driver.set_airplay_monitor_state("STALE")
    C4Driver.close_airplay_control_client("AirPlay monitor watchdog missing data channel")
    C4Driver.schedule_airplay_monitor_retry("watchdog missing data channel")
    return
  end

  local last_activity = AirPlay.monitor_last_activity_ms or 0
  local age = C4Driver.now_ms() - last_activity
  if last_activity > 0 and age > AirPlay.monitor_stale_ms then
    C4Driver.set_airplay_monitor_state("STALE")
    C4Driver.close_airplay_control_client("AirPlay monitor watchdog stale")
    C4Driver.schedule_airplay_monitor_retry("watchdog stale")
    return
  end

  local ok, err = pcall(function() data_channel:send_heartbeat() end)
  if not ok then
    C4Driver.set_airplay_monitor_state("FAILED")
    C4Driver.close_airplay_control_client("AirPlay monitor heartbeat failed")
    C4Driver.schedule_airplay_monitor_retry(err or "heartbeat failed")
    return
  end
  -- Earliest point the tunnel is worth calling stable: it survived a full
  -- heartbeat interval and the heartbeat wrote cleanly.
  C4Driver.airplay_monitor_retry_succeeded()
  C4Driver.schedule_airplay_monitor_watchdog()
end

function C4Driver.start_airplay_monitor(reason)
  C4Driver.ensure_crypto_provider()
  local host = Properties and Properties["Apple TV Address"]
  if not host or host == "" then
    Log.error("Apple TV Address is required")
    return nil, "Apple TV Address is required"
  end

  local credentials = AirPlay.credentials or (Driver.state and Driver.state.airplay_credentials and Credentials.parse(Driver.state.airplay_credentials))
  if not credentials or credentials.type ~= "HAP" then
    Log.debug("AirPlay monitor skipped: AirPlay HAP credentials are not available")
    return nil, "AirPlay HAP credentials are required"
  end

  AirPlay.monitor_enabled = true
  C4Driver.cancel_timer("AppleTV_airplay_monitor_retry")
  C4Driver.cancel_timer("AppleTV_airplay_monitor_watchdog")
  C4Driver.schedule_airplay_monitor_start_watchdog()

  local function start_monitor(port)
    C4Driver.close_airplay_control_client("starting AirPlay monitor")
    AirPlay.port = port or AirPlay.port or 7000
    AirPlay.monitor_last_activity_ms = C4Driver.now_ms()
    C4Driver.set_airplay_monitor_state("CONNECTING")
    AirPlay.control_client = AirPlayControlClient.new({
      host = host,
      port = AirPlay.port,
      credentials = credentials,
      crypto = Crypto,
      probe = "tunnel_setup",
      on_tunnel_setup = function(result)
        if result and result.data_port then
          Log.debug("AirPlay monitor active: dataPort=" .. tostring(result.data_port))
          C4Driver.airplay_monitor_connected()
          C4Driver.mark_airplay_monitor_activity("tunnel ready")
          C4Driver.schedule_airplay_monitor_watchdog()
        else
          Log.debug("AirPlay monitor setup incomplete")
          C4Driver.set_airplay_monitor_state("SETUP_INCOMPLETE")
          C4Driver.schedule_airplay_monitor_retry("setup incomplete")
        end
      end,
      on_activity = function(activity_reason)
        C4Driver.mark_airplay_monitor_activity(activity_reason)
      end,
      on_disconnect = function(err)
        C4Driver.set_airplay_monitor_state("DISCONNECTED")
        C4Driver.schedule_airplay_monitor_retry(err or "disconnect")
      end,
      on_error = function(err)
        C4Driver.set_airplay_monitor_state("FAILED")
        C4Driver.schedule_airplay_monitor_retry(err or "error")
      end,
    })
    Log.debug("AirPlay monitor starting" .. (reason and (": " .. tostring(reason)) or ""))
    return AirPlay.control_client:connect(host, AirPlay.port)
  end

  if AirPlay.port then
    return start_monitor(AirPlay.port)
  end

  Log.debug("AirPlay monitor waiting for AirPlay port discovery")
  C4Driver.set_airplay_monitor_state("DISCOVERING")
  return MDNS.discover_airplay_info(host, function(info)
    if info and info.port then
      AirPlay.port = info.port
      AirPlay.txt = info.txt or {}
      start_monitor(info.port)
    else
      Log.debug("AirPlay monitor skipped: AirPlay service not discovered")
      C4Driver.set_airplay_monitor_state("NOT_FOUND")
      C4Driver.schedule_airplay_monitor_retry("AirPlay service not discovered")
    end
  end)
end

function C4Driver.stop_airplay_monitor(reason)
  AirPlay.monitor_enabled = false
  AirPlay.monitor_retry_attempts = 0
  AirPlay.monitor_stall_logged = false
  C4Driver.cancel_timer("AppleTV_airplay_monitor_start")
  C4Driver.cancel_timer("AppleTV_airplay_monitor_retry")
  C4Driver.cancel_timer("AppleTV_airplay_monitor_watchdog")
  C4Driver.cancel_timer("AppleTV_airplay_monitor_start_watchdog")
  C4Driver.close_airplay_control_client(reason or "stopping AirPlay monitor")
  C4Driver.set_airplay_monitor_state("STOPPED")
end

function C4Driver.schedule_airplay_monitor_start(reason)
  if not (AirPlay.credentials or (Driver.state and Driver.state.airplay_credentials)) then
    Log.debug("AirPlay monitor auto-start skipped: no AirPlay credentials")
    return
  end
  if not has_c4() then
    return
  end
  if type(SetTimer) == "function" then
    C4Driver.cancel_timer("AppleTV_airplay_monitor_start")
    C4Driver.set_airplay_monitor_state("SCHEDULED")
    local ok, err = pcall(SetTimer, "AppleTV_airplay_monitor_start", 2000, function()
      C4Driver.start_airplay_monitor(reason or "room active")
    end)
    if not ok then
      Log.debug("AirPlay monitor auto-start timer unavailable: " .. tostring(err))
      return
    end
    Log.debug("AirPlay monitor auto-start scheduled")
  else
    C4Driver.start_airplay_monitor(reason or "room active")
  end
end


function C4Driver.import_airplay_credentials(detail_string)
  assert(type(detail_string) == "string" and detail_string ~= "", "AirPlay credentials are required")
  local credentials = Credentials.parse(detail_string)
  local canonical = Credentials.stringify(credentials)

  Driver.state = Driver.state or {}
  Driver.state.airplay_credentials = canonical
  AirPlay.credentials = credentials
  Storage.save(Driver.state)
  C4Driver.set_connection_state("AirPlay Credentials Imported")
  return credentials
end

function C4Driver.try_companion_credentials_for_airplay()
  C4Driver.ensure_pairing_crypto_ready()
  local host = Properties and Properties["Apple TV Address"]
  if not host or host == "" then
    error("Apple TV Address is required")
  end
  local credentials = Companion.credentials or C4Driver.load_persisted_credentials()
  if not credentials or credentials.type ~= "HAP" then
    error("Pair Apple TV successfully before testing shared AirPlay credentials")
  end

  local candidate = Credentials.parse(Credentials.stringify(credentials))
  local completed = false
  C4Driver.close_airplay_control_client("starting shared credential probe")
  C4Driver.set_connection_state("Testing Shared AirPlay Credentials")

  local function start_probe(port)
    AirPlay.port = port or AirPlay.port or 7000
    local client
    client = AirPlayControlClient.new({
      host = host,
      port = AirPlay.port,
      credentials = candidate,
      crypto = Crypto,
      probe = "info",
      on_info = function(response)
        if response.status < 200 or response.status >= 300 then
          error("AirPlay encrypted /info HTTP " .. tostring(response.status))
        end
        completed = true
        C4Driver.import_airplay_credentials(Credentials.stringify(candidate))
        C4Driver.set_connection_state("Shared AirPlay Credentials Accepted")
        Log.debug("Companion credentials accepted by AirPlay Pair-Verify")
      end,
      on_error = function(err)
        if completed then return end
        Log.error("Companion credentials rejected by AirPlay: " .. tostring(err))
        C4Driver.set_connection_state("Shared AirPlay Credentials Rejected")
      end,
      on_disconnect = function(err)
        if completed then return end
        Log.debug("shared AirPlay credential probe disconnected: " .. tostring(err))
        C4Driver.set_connection_state("Shared AirPlay Credentials Rejected")
      end,
    })
    AirPlay.control_client = client
    client:connect()
    return client
  end

  if AirPlay.port then
    return start_probe(AirPlay.port)
  end
  C4Driver.set_connection_state("Discovering AirPlay for Shared Credentials")
  return MDNS.discover_airplay_info(host, function(info)
    if info and info.port then
      AirPlay.txt = info.txt or {}
      start_probe(info.port)
    else
      C4Driver.set_connection_state("AirPlay Not Found")
    end
  end)
end

function C4Driver.dispose_companion_client(client)
  client = client or Companion.client
  if not client then return end
  if client.dispose then
    client:dispose()
  elseif client.close then
    client:close()
  end
end

function C4Driver.load_persisted_airplay_credentials()
  local raw = Driver.state and Driver.state.airplay_credentials
  if not raw or raw == "" then
    return nil
  end

  local ok, credentials_or_err = pcall(Credentials.parse, raw)
  if not ok then
    Log.error("stored AirPlay credentials are invalid: " .. tostring(credentials_or_err))
    return nil
  end

  AirPlay.credentials = credentials_or_err
  Log.debug("AirPlay credentials loaded")
  return credentials_or_err
end

function C4Driver.launch_app_selection(selection)
  selection = tostring(selection or "")
  local app_id, err = Companion.resolve_app_selection(selection)
  if not app_id and Companion.looks_like_launch_identifier(selection) then
    app_id = selection
  end
  if not app_id then
    err = err or "enter a bundle id, URL, or app name from the Launch App list"
    Log.error("Launch App failed: " .. tostring(err))
    error(err)
  end
  return C4Driver.launch_app(app_id)
end

function C4Driver.launch_selected_app()
  local selection = Properties and (Properties["Launch App"] or Properties["Selected App"]) or ""
  if selection == "" then selection = C4Driver.last_selected_app or "" end
  return C4Driver.launch_app_selection(selection)
end

-- Picking a row launches it, then clears the pick so the same app can be
-- picked again. Late init replays every property, so only later picks count.
function C4Driver.on_launch_app_picked(value)
  if not C4Driver.properties_replayed or not value or value == "" then return end
  C4Driver.last_selected_app = value
  C4Driver.update_property("Launch App", "")
  local ok, err = pcall(C4Driver.launch_app_selection, value)
  if not ok then Log.debug("Launch App pick not launched: " .. tostring(err)) end
end

function C4Driver.import_credentials(detail_string)
  assert(type(detail_string) == "string" and detail_string ~= "", "Companion credentials are required")
  local credentials = Credentials.parse(detail_string)
  local canonical = Credentials.stringify(credentials)

  C4Driver.dispose_companion_client(Companion.client)
  Driver.state = Driver.state or {}
  Driver.state.companion_credentials = canonical
  Companion.credentials = credentials
  Companion.client = nil
  OpenSSLCrypto.ed25519_private_key_cache = {}
  Storage.save(Driver.state)
  C4Driver.set_connection_state("Credentials Imported")
  C4Driver.update_property("Pairing PIN", "")
  return credentials
end

function C4Driver.load_persisted_credentials()
  local raw = Driver.state and Driver.state.companion_credentials
  if not raw or raw == "" then
    return nil
  end

  local ok, credentials_or_err = pcall(Credentials.parse, raw)
  if not ok then
    Log.error("stored Companion credentials are invalid: " .. tostring(credentials_or_err))
    C4Driver.set_connection_state("Invalid Credentials")
    return nil
  end

  Companion.credentials = credentials_or_err
  C4Driver.set_connection_state("Credentials Loaded")
  return credentials_or_err
end

function C4Driver.reset_pairing()
  C4Driver.cancel_timer("AppleTV_companion_watchdog")
  C4Driver.dispose_companion_client(Companion.client)
  C4Driver.pairing_target = nil
  Driver.state = Driver.state or {}
  Driver.state.companion_credentials = nil
  Driver.state.airplay_credentials = nil
  Driver.state.app_list = nil
  Driver.state.crypto_cache = nil
  OpenSSLCrypto.ed25519_private_key_cache = {}
  Companion.credentials = nil
  AirPlay.credentials = nil
  C4Driver.stop_airplay_monitor("reset pairing")
  Companion.client = nil
  Companion.app_list = {}
  Companion.app_list_rows = {}
  Companion.current_app = nil
  Companion.now_playing = {}
  Storage.save(Driver.state)
  C4Driver.update_property("Launch App", "")
  C4Driver.update_property_list("Launch App", { "" })
  C4Driver.update_property("Current App", "")
  C4Driver.publish_now_playing()
  C4Driver.update_property("Pairing PIN", "")
  C4Driver.set_connection_state("Disconnected")
end

function C4Driver.close_airplay_control_client(reason)
  if not AirPlay.control_client then return end
  if reason and reason ~= "" then
    Log.debug("AirPlay control closing existing session: " .. tostring(reason))
  end
  if AirPlay.control_client.close then
    AirPlay.control_client:close()
  end
  AirPlay.control_client = nil
end

function C4Driver.disconnect_companion()
  C4Driver.cancel_timer("AppleTV_companion_watchdog")
  C4Driver.cancel_menu_tap_on_select("companion disconnected")
  MDNS.cancel_all()
  C4Driver.dispose_companion_client(Companion.client)
  C4Driver.stop_airplay_monitor("disconnect")
  Companion.client = nil
  C4Driver.set_connection_state("Disconnected")
end

function C4Driver.ensure_companion_client()
  if Companion.client then
    if Companion.client.needs_reconnect and Companion.client:needs_reconnect() then
      local host = Companion.client.host
      if MDNS.has_cached_port(host) then
        Companion.client.port = MDNS.cached_port(host)
        Companion.client:connect()
      else
        Log.debug("Companion reconnect waiting for Companion port discovery")
        MDNS.discover_companion_port(host, function(port)
          if not Companion.client then return end
          Companion.client.port = port or MDNS.DEFAULT_COMPANION_PORT
          Companion.client:connect()
        end)
      end
    end
    return Companion.client
  end
  return C4Driver.connect_companion()
end

function C4Driver.schedule_companion_watchdog()
  if not (has_c4() and type(SetTimer) == "function") then return end
  C4Driver.cancel_timer("AppleTV_companion_watchdog")
  local ok, err = pcall(SetTimer, "AppleTV_companion_watchdog", Companion.watchdog_interval_ms, function()
    C4Driver.check_companion_watchdog()
  end)
  if not ok then
    Log.debug("Companion watchdog timer unavailable: " .. tostring(err))
  end
end

function C4Driver.companion_watchdog_teardown(client, reason)
  Log.debug("Companion watchdog " .. tostring(reason))
  local ok, err = pcall(function()
    client:close({ clear_pending_commands = false })
  end)
  if not ok then
    Log.debug("Companion watchdog close failed: " .. tostring(err))
    client.transport = nil
    client:clear_runtime_state({ clear_pending_commands = false })
    client:set_state("DISCONNECTED")
  end
  C4Driver.set_connection_state("DISCONNECTED")
  if Companion.client == client and client.credentials and client.connect then
    local reconnect_ok, reconnect_err = pcall(function() client:connect() end)
    if not reconnect_ok then
      Log.debug("Companion watchdog reconnect failed: " .. tostring(reconnect_err))
    end
  end
  C4Driver.schedule_companion_watchdog()
end

function C4Driver.check_companion_watchdog()
  local client = Companion.client
  if not client then return end
  if client.cleanup_pending_responses then
    client:cleanup_pending_responses()
  end

  local state = tostring(client.state or "")
  local active = state == "READY" or state == "SESSION_ACTIVE" or state:match("^SESSION_")
  if active and client.transport then
    local now = C4Driver.now_ms()
    local last_activity = client.last_rx_ms or client.session_active_since_ms or client.last_tx_ms or 0
    local age = now - last_activity
    local ready = client.is_ready_for_commands and client:is_ready_for_commands()

    if not ready then
      -- Nothing to probe with yet, and here silence does mean a stalled
      -- handshake.
      if last_activity > 0 and age > Companion.watchdog_stale_ms then
        return C4Driver.companion_watchdog_teardown(client,
          "startup stalled: state=" .. state .. " age_ms=" .. tostring(age))
      end
      C4Driver.schedule_companion_watchdog()
      return
    end

    -- An idle session is silent by design, so only an unanswered probe counts
    -- as death.
    local keepalive_at = client.keepalive_sent_at_ms
    if keepalive_at and (client.last_rx_ms or 0) >= keepalive_at then
      client.keepalive_sent_at_ms = nil
      keepalive_at = nil
    end

    if keepalive_at then
      local outstanding = now - keepalive_at
      if outstanding > Companion.keepalive_timeout_ms then
        return C4Driver.companion_watchdog_teardown(client,
          "keepalive unanswered: outstanding_ms=" .. tostring(outstanding))
      end
    elseif last_activity > 0 and age >= Companion.keepalive_idle_ms then
      client:send_keepalive()
    end
  end

  C4Driver.schedule_companion_watchdog()
end

function C4Driver.start_companion_client(client, host, label)
  C4Driver.schedule_companion_watchdog()
  if MDNS.has_cached_port(host) then
    client.port = MDNS.cached_port(host)
    client:connect()
    return
  end

  Log.debug((label or "Companion") .. " waiting for Companion port discovery")
  MDNS.discover_companion_port(host, function(port)
    if Companion.client ~= client then return end
    client.port = port or MDNS.DEFAULT_COMPANION_PORT
    Log.debug((label or "Companion") .. " connecting after port discovery: port=" ..
      tostring(client.port))
    client:connect()
  end)
end

function C4Driver.build_companion_client(host, options)
  options = options or {}
  local label = options.label or "Companion"
  C4Driver.dispose_companion_client(Companion.client)
  local client = CompanionClient.new({
    host = host,
    port = MDNS.cached_port(host),
    credentials = options.credentials,
    crypto = Crypto,
    on_state = function(state)
      C4Driver.set_connection_state(state)
      C4Driver.note_companion_session(state)
    end,
    on_message = function(message)
      C4Driver.handle_companion_message(message)
    end,
    on_connection_refused = function(refused_client)
      if refused_client._port_rediscover_attempted then
        Log.debug(label .. " TCP refused after rediscovery; not retrying again")
        return
      end
      refused_client._port_rediscover_attempted = true
      MDNS.invalidate(host)
      Log.debug(label .. " TCP refused; rediscovering Companion port")
      MDNS.discover_companion_port(host, function(port)
        if Companion.client ~= refused_client then return end
        refused_client.port = port or MDNS.DEFAULT_COMPANION_PORT
        Log.debug(label .. " retrying TCP connect after port discovery: port=" ..
          tostring(refused_client.port))
        refused_client:connect()
      end)
    end,
    on_pair_setup_m2 = options.on_pair_setup_m2,
    on_paired = options.on_paired,
  })
  Companion.client = client
  return client
end

function C4Driver.connect_companion()
  C4Driver.ensure_crypto_provider()
  local host = Properties and Properties["Apple TV Address"]
  local credentials = Companion.credentials or C4Driver.load_persisted_credentials()
  if not credentials then
    Log.error("pair this driver before connecting")
    error("pair this driver before connecting")
  end
  if Companion.client then
    if Companion.client.needs_reconnect and Companion.client:needs_reconnect() then
      Companion.client:connect()
    else
      Log.debug("Companion connect requested while client exists: state=" .. tostring(Companion.client.state))
    end
    return Companion.client
  end

  local client = C4Driver.build_companion_client(host, {
    label = "Companion",
    credentials = credentials,
  })
  C4Driver.start_companion_client(client, host, "Companion")
  return client
end

function C4Driver.pair_companion()
  C4Driver.ensure_pairing_crypto_ready()
  local host = Properties and Properties["Apple TV Address"]
  if not host or host == "" then
    Log.error("set Apple TV Address before pairing")
    error("Apple TV Address is required for pairing")
  end
  C4Driver.begin_pairing("companion")
  C4Driver.update_property("Pairing PIN", "")
  local client = C4Driver.build_companion_client(host, {
    label = "Pair-Setup",
    on_pair_setup_m2 = function()
      C4Driver.set_connection_state("Enter PIN from Apple TV")
    end,
    on_paired = function(credentials)
      C4Driver.import_credentials(Credentials.stringify(credentials))
      C4Driver.finish_pairing("companion")
      Log.debug("Pair-Setup complete, credentials saved")
      local ok, result_or_err = pcall(C4Driver.try_companion_credentials_for_airplay)
      if not ok then
        Log.error("automatic AirPlay credential sharing failed to start: " .. tostring(result_or_err))
        C4Driver.set_connection_state("Apple TV Paired; AirPlay Setup Failed")
      elseif result_or_err then
        Log.debug("automatic AirPlay credential sharing started")
      end
    end,
  })
  C4Driver.start_companion_client(client, host, "Pair-Setup")
  client:request_pair_setup()
  return client
end

function C4Driver.cancel_timer(name)
  if type(CancelTimer) == "function" then
    pcall(CancelTimer, name)
  elseif has_c4() and C4.KillTimer then
    pcall(function() C4:KillTimer(name) end)
  end
end

function C4Driver.cancel_driver_timers()
  C4Driver.cancel_timer("AppleTV_reselect_passthrough")
  C4Driver.cancel_timer(C4MiniApps.native_handoff_timer)
  for timer_name in pairs(C4MiniApps.active_handoff_timers or {}) do
    C4Driver.cancel_timer(timer_name)
  end
  C4MiniApps.active_handoff_timers = {}
  C4Driver.cancel_timer("AppleTV_mdns_timeout")
  C4Driver.cancel_timer("AppleTV_tv_rc_session_start_timeout")
  C4Driver.cancel_timer("AppleTV_companion_watchdog")
  C4Driver.cancel_timer("AppleTV_airplay_monitor_start")
  C4Driver.cancel_timer("AppleTV_airplay_monitor_retry")
  C4Driver.cancel_timer("AppleTV_airplay_monitor_watchdog")
  C4Driver.cancel_timer("AppleTV_airplay_monitor_start_watchdog")
  C4Driver.cancel_timer(Companion.launch.timer)
  C4Driver.cancel_timer(Companion.menu_tap_timer)
  C4Driver.cancel_timer(Companion.hold_timer)
  C4Driver.cancel_timer(Companion.hold_release_timer)
  MDNS.cancel_all()
end

function C4Driver.button_hold(name, duration_ms)
  local down = Companion.button(name, 1)
  if not (has_c4() and type(SetTimer) == "function") then
    return { down, Companion.button(name, 2) }
  end
  C4Driver.cancel_timer(Companion.hold_timer)
  local ok, err = pcall(SetTimer, Companion.hold_timer, duration_ms or Companion.hold_ms, function()
    Companion.button(name, 2)
  end)
  if not ok then
    Log.debug("HID hold timer unavailable: " .. tostring(err))
    return { down, Companion.button(name, 2) }
  end
  return { down }
end

local DOWN_ACTIONS = { down = true, press = true, start = true }
local UP_ACTIONS = { up = true, release = true, stop = true }

function C4Driver.max_hold_ms()
  local seconds = tonumber(Properties and Properties["Max Hold Time"]) or 10
  return math.max(1, math.min(60, seconds)) * 1000
end

function C4Driver.release_held_button(reason)
  local held = Companion.held_button
  if not held then return nil end
  Companion.held_button = nil
  C4Driver.cancel_timer(Companion.hold_release_timer)
  Log.debug("HID release " .. held .. ": " .. reason)
  return Companion.button(held, 2)
end

-- A lost release would leave tvOS holding the button (scrubbing, menus), so
-- one held button at a time and a Max Hold Time safety release.
function C4Driver.remote_button_action(hid, action, options)
  local verb = string.lower(tostring(action or ""))
  if DOWN_ACTIONS[verb] then
    if Companion.held_button == hid then return nil end
    C4Driver.release_held_button("another button pressed")
    Companion.held_button = hid
    if has_c4() and type(SetTimer) == "function" then
      pcall(SetTimer, Companion.hold_release_timer, C4Driver.max_hold_ms(), function()
        if C4Driver.release_held_button("no release within Max Hold Time") then
          fire_event("Hold Timed Out")
        end
      end)
    end
    return { Companion.button(hid, 1, options) }
  end
  if UP_ACTIONS[verb] then
    if Companion.held_button ~= hid then
      Log.debug("HID release " .. hid .. " ignored: not held")
      return nil
    end
    return { C4Driver.release_held_button("released") }
  end
  if verb == "hold" or verb == "longpress" or verb == "long_press" then
    return C4Driver.button_hold(hid)
  end
  return Companion.button_action(hid, action, options)
end

function C4Driver.send_remote_button(hid, action, hold)
  if Companion.credentials or (Driver.state and Driver.state.companion_credentials) then
    C4Driver.ensure_companion_client()
  end
  C4Driver.ensure_airplay_monitor_for_room("device specific command")
  if hold then
    return C4Driver.button_hold(hid)
  end
  return Companion.button_action(hid, action)
end

-- EC: Composer action and command dispatch (DCP normalises spaces→underscores and handles LUA_ACTION)
EC.LAUNCH_APP = function(params)
  params = params or {}
  local selection = params["Bundle ID or URL"]
    or params.BUNDLE_ID_OR_URL
    or params.bundle_id_or_url
    or ""
  return C4Driver.launch_app_selection(selection)
end
-- Programming sends command <name> with spaces; handlers.lua turns them into underscores.
EC.Launch_App = EC.LAUNCH_APP
EC.LAUNCH_APP_BY_ID = EC.LAUNCH_APP
EC.Launch_App_By_ID = EC.LAUNCH_APP
EC.REFRESH_APP_LIST = function()
  return C4Driver.refresh_app_list()
end
EC.PRINT_APP_LIST = function()
  return C4Driver.print_app_list()
end
EC.REFRESH_NATIVE_APPLE_TV_DRIVERS = function()
  return C4MiniApps.refresh_native_apple_tv_drivers()
end
EC.LAUNCH_SELECTED_APP = function()
  return C4Driver.launch_selected_app()
end
EC.RESET_PAIRING = function()
  return C4Driver.reset_pairing()
end
EC.CONNECT_COMPANION = function()
  return C4Driver.connect_companion()
end
EC.DISCONNECT_COMPANION = function()
  return C4Driver.disconnect_companion()
end
EC.START_AIRPLAY_MONITOR = function()
  return C4Driver.start_airplay_monitor("manual")
end
EC.STOP_AIRPLAY_MONITOR = function()
  return C4Driver.stop_airplay_monitor("manual")
end
EC.TRY_SHARED_AIRPLAY_CREDENTIALS = function()
  return C4Driver.try_companion_credentials_for_airplay()
end
EC.IMPORT_COMPANION_CREDENTIALS = function(params)
  return C4Driver.import_credentials(params.CREDENTIALS or params.credentials or "")
end
EC.IMPORT_AIRPLAY_CREDENTIALS = function(params)
  return C4Driver.import_airplay_credentials(params.CREDENTIALS or params.credentials or "")
end
EC.PAIR_COMPANION = function()
  return C4Driver.pair_companion()
end

-- Device Specific Commands, for buttons Control4 never routes as proxy commands
-- (CONTROL4, PREV) and for programming that has no remote behind it.
C4Driver.remote_buttons = {
  ["Home"] = { "HOME" },
  ["Menu"] = { "MENU" },
  ["Guide"] = { "GUIDE" },
  ["Select"] = { "SELECT" },
  ["Play/Pause"] = { "PLAY_PAUSE" },
  ["Channel Up"] = { "CHANNEL_UP" },
  ["Channel Down"] = { "CHANNEL_DOWN" },
  ["Volume Up"] = { "VOLUME_UP" },
  ["Volume Down"] = { "VOLUME_DOWN" },
  ["Page Up"] = { "PAGE_UP" },
  ["Page Down"] = { "PAGE_DOWN" },
  ["Control Center"] = { "HOME", hold = true },
  ["App Switcher"] = { "HOME", action = "double" },
  ["Sleep"] = { "SLEEP" },
  ["Wake"] = { "WAKE" },
}

for name, entry in pairs(C4Driver.remote_buttons) do
  local handler = function()
    return C4Driver.send_remote_button(entry[1], entry.action, entry.hold)
  end
  EC[(name:gsub("%s+", "_"))] = handler
  EC[(name:upper():gsub("[%s/]", "_"))] = handler
end

function C4Driver.init()
  Log.output("Lua runtime: " .. tostring(_VERSION) ..
    ", chacha20=" .. ChaCha20Poly1305Pure.keystream_backend() ..
    ", ed25519=" .. OpenSSLCrypto.ed25519_backend() ..
    ", x25519=" .. OpenSSLCrypto.x25519_backend() ..
    ", hmac=" .. OpenSSLCrypto.hmac_backend())
  Driver.state = Storage.load()
  DEBUGPRINT = Properties and Properties["Debug Mode"] == "On"
  Companion.app_list = Driver.state.app_list or {}
  local _, rows = Companion.parse_app_list(Companion.app_list)
  Companion.app_list_rows = rows
  C4Driver.update_property("Pairing PIN", "")
  C4Driver.publish_app_list()
  if not Voice.enabled() then C4MiniApps.refresh_native_apple_tv_drivers() end
  C4Driver.load_persisted_credentials()
  C4Driver.load_persisted_airplay_credentials()
  Log.debug("driver init " .. Driver.version())
end

function C4Driver.late_init()
  if C4MiniApps.USES_DEDICATED_SWITCHER then
    C4MiniApps.hide_proxy_in_all_rooms(C4MiniApps.SWITCHER_PROXY)
  end
  C4MiniApps.register_rooms()
  C4Driver.add_variables()
  Voice.init()
  MSP.link_switch()
  MSP.publish(true)
  Log.debug("driver late init")
end

function C4Driver.destroy()
  C4Driver.cancel_driver_timers()
  C4Driver.dispose_companion_client(Companion.client)
  Companion.client = nil
  C4Driver.close_airplay_control_client("driver destroy")
  AirPlay.monitor_enabled = false
  Log.debug("driver destroyed")
end

-- OPC: Property change dispatch (DCP replaces spaces with underscores in the key)
OPC.Pairing_PIN = function(value)
  if value and value ~= "" then
    if C4Driver.pairing_target == "companion" and Companion.client and
        Companion.client.state == "PAIR_SETUP_AWAITING_PIN"
    then
      local ok, err = pcall(function() Companion.client:pair_setup_submit_pin(value) end)
      if not ok then
        Log.error("PIN submission failed: " .. tostring(err))
      end
    else
      Log.error("Pairing PIN ignored: no matching active pairing target")
    end
  end
end

OPC.AirPlay_Credentials = function(value)
  if value and value ~= "" and
      (value ~= (Driver.state and Driver.state.airplay_credentials) or not AirPlay.credentials)
  then
    local ok, err = pcall(function() C4Driver.import_airplay_credentials(value) end)
    if not ok then
      Log.error("AirPlay credentials import failed: " .. tostring(err))
    end
  end
end

OPC.Debug_Mode = function(value)
  DEBUGPRINT = (value == "On")
end

OPC.Launch_App = function(value)
  C4Driver.on_launch_app_picked(value)
end

OPC.Apple_TV_Selector = function(value)
  Voice.activate(value)
end

-- AppleBridge reports to the device it maps to a HAP remote.
EC.ACTIVE = function(params) Voice.on_active(params or {}) end
EC.NOT_ACTIVE = function() Voice.set_ptt_url("") end
EC.AVAILABLE_CHANGED = function(params) Voice.on_available_changed(params) end
EC.NOT_SUPPORTED = function() Log.error("AppleBridge: Apple TV voice is not supported on this controller") end

-- Voice Coordinator reads these to build the room's appletv voice target.
UIR.GET_PTT_URL = function()
  if not Voice.enabled() then return "<PTT><URL></URL><Protocol></Protocol></PTT>" end
  return "<PTT><URL>" .. Voice.ptt_url .. "</URL><Protocol>Control4</Protocol></PTT>"
end
UIR.GET_VOICE_TARGET_CONFIG = function()
  return "<TargetConfig>" .. Voice.target_config() .. "</TargetConfig>"
end
UIR.GET_VOICE_TARGET_TYPE = function()
  return "<TargetType>" .. (Voice.enabled() and "appletv" or "") .. "</TargetType>"
end

-- OSE: System event dispatch (DCP parses the event name automatically)
OSE.OnPIP = function()
  C4MiniApps.register_rooms()
  C4MiniApps.refresh_native_apple_tv_drivers()
end

-- RFP: Proxy command dispatch — route all proxy bindings to handle_proxy_command
local function rfp_handler(idBinding, strCommand, tParams, args)
  if (idBinding == MSP.proxy or idBinding == MSP.switch) and C4Driver.media_service() then
    if idBinding == MSP.proxy then return MSP.proxy_command(strCommand, tParams, args) end
    return MSP.switch_command(strCommand, tParams)
  end
  return C4MiniApps.handle_proxy_command(idBinding, strCommand, tParams)
end
RFP[5001] = rfp_handler
RFP[5002] = rfp_handler
for _bid = 3101, 3125 do
  RFP[_bid] = rfp_handler
end

-- OnDriver* lifecycle callbacks — DCP does not define these, so we keep them.
function OnDriverInit(dit)
  C4Driver.init(dit)
end

function OnDriverLateInit(dit)
  C4Driver.late_init(dit)
  for property, _ in pairs(Properties or {}) do
    OnPropertyChanged(property)
  end
  C4Driver.properties_replayed = true
end

function OnDriverDestroyed(dit)
  C4Driver.destroy(dit)
end

-- Composer Programming DYNAMIC_LIST params (OS 3.3+). Same entries as the
-- Actions-tab "Launch App" property, populated by Refresh App List.
function GetCommandParamList(commandName, paramName)
  if (commandName == "Launch App" or commandName == "Launch_App" or commandName == "LAUNCH_APP")
      and (paramName == "Bundle ID or URL" or paramName == "BUNDLE_ID_OR_URL")
  then
    local rows = Companion.app_list_rows
    if not rows or #rows == 0 then
      -- Hint rather than an empty dropdown. It carries no bundle id, so firing
      -- it errors cleanly.
      return { "", "(no apps - run Refresh App List first)" }
    end
    return Companion.app_selector_items(rows)
  end
end

local CONDITIONS = {
  IS_PLAYING = { "Playing", function() return Companion.proxy_play_state == "PLAY" end },
  IS_PAUSED = { "Paused", function() return Companion.proxy_play_state == "PAUSE" end },
  IS_ASLEEP = { "Asleep", function() return Companion.attention_state == 1 end },
  IS_SCREENSAVER = { "On", function() return Companion.attention_state == 2 end },
  IS_CONNECTED = { "Connected", function() return Companion.session_connected == true end },
}

-- BOOL conditionals pass VALUE as the chosen true_text or false_text.
function TestCondition(name, params)
  params = params or {}
  local value = tostring(params.VALUE or "")
  local result
  local condition = CONDITIONS[name]
  if condition then
    local want = value == "" or value == condition[1] or string.lower(value) == "true"
    result = condition[2]() == want
  elseif name == "CURRENT_APP" then
    local app = Companion.current_app or {}
    value = string.lower(value:match("^%s*(.-)%s*$"))
    result = value ~= "" and (value == string.lower(app.identifier or "") or value == string.lower(app.name or ""))
  else
    Log.debug("unknown conditional " .. tostring(name))
    return false
  end
  if params.LOGIC == "NOT_EQUAL" then return not result end
  return result
end


Driver.Log = Log
Driver.Refused = Refused
Driver.Bytes = Bytes
Driver.MDNS = MDNS
Driver.TLV8 = TLV8
Driver.OPACK = OPACK
Driver.SRP = SRP
Driver.CompanionFrame = CompanionFrame
Driver.CompanionSession = CompanionSession
Driver.HAPSession = HAPSession
Driver.ChaCha20Poly1305Pure = ChaCha20Poly1305Pure
Driver.CompanionClient = CompanionClient
Driver.Companion = Companion
Driver.AirPlay = AirPlay
Driver.AirPlayHTTP = AirPlayHTTP
Driver.AirPlayControlClient = AirPlayControlClient
Driver.AirPlayDataChannelClient = AirPlayDataChannelClient
Driver.BPlist = BPlist
Driver.PB = PB
Driver.PairVerify = PairVerify
Driver.PairSetup = PairSetup
Driver.Crypto = Crypto
Driver.OpenSSLCrypto = OpenSSLCrypto
Driver.X25519Pure = X25519Pure
Driver.Ed25519Pure = Ed25519Pure
Driver.Storage = Storage
Driver.Credentials = Credentials
Driver.C4MiniApps = C4MiniApps
Driver.C4Driver = C4Driver

return Driver
