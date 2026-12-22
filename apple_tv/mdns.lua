-- Finds the Companion and AirPlay ports.

local shared = require("apple_tv.shared")
local has_c4, clock_ms, Log = shared.has_c4, shared.clock_ms, shared.Log

local MDNS = {}
MDNS.SERVICE = "_companion-link._tcp.local"
MDNS.AIRPLAY_SERVICE = "_airplay._tcp.local"
MDNS.PORT = 5353
MDNS.DEFAULT_COMPANION_PORT = 49153
MDNS.binding = nil
MDNS.host = nil
MDNS.pending_callback = nil
MDNS.pending_label = nil
MDNS.pending_cache_companion_port = false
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
        local _, i = dns_read_u16(data, rdata_start)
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
  MDNS.pending_label = nil
  MDNS.pending_cache_companion_port = false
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
  local label = MDNS.pending_label or "mDNS"
  local cache_companion_port = MDNS.pending_cache_companion_port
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
    local found = port or (info.txt and next(info.txt) ~= nil)
    callback(found and info or nil)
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
  MDNS.pending_label = label
  MDNS.pending_cache_companion_port = service_name == MDNS.SERVICE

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

return {
  MDNS = MDNS,
}
