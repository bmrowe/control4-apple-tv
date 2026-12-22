-- The AirPlay control, event and data channel clients.

local shared = require("apple_tv.shared")
local C4Driver, Log, Refused, Bytes = shared.C4Driver, shared.Log, shared.Refused, shared.Bytes
local BPlist = require("apple_tv.bplist").BPlist
local crypto = require("apple_tv.crypto")
local Crypto, crypto_method = crypto.Crypto, crypto.crypto_method
local PB = require("apple_tv.protobuf").PB
local PairVerify = require("apple_tv.pairing").PairVerify
local session = require("apple_tv.session")
local enforce_buffer_limit, TCP, HAPSession = session.enforce_buffer_limit, session.TCP, session.HAPSession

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
  -- Per frame, checked against its declared size; queue updates can be large.
  max_data_frame_bytes = 262144,
  monitor_last_activity_ms = nil,
}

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

-- Returns the first complete message and its first line, then what follows it.
-- (nil, buffer) means wait for more; (nil, nil) means it can't be parsed.
function AirPlayHTTP.split_message(buffer)
  local header_end = buffer:find("\r\n\r\n", 1, true)
  if not header_end then return nil, buffer end

  local header_block = buffer:sub(1, header_end - 1)
  local first_line, header_lines = header_block:match("^([^\r\n]+)\r\n?(.*)$")
  if not first_line then return nil, nil end

  local headers = {}
  for line in header_lines:gmatch("([^\r\n]+)") do
    local key, value = line:match("^([^:]+):%s*(.*)$")
    if key then
      headers[key:lower()] = value
      headers[key] = value
    end
  end
  local body_start = header_end + 4
  local body_end = body_start + (tonumber(headers["content-length"] or "0") or 0) - 1
  if #buffer < body_end then return nil, buffer end

  return {
    headers = headers,
    body = buffer:sub(body_start, body_end),
    raw_headers = header_block,
  }, buffer:sub(body_end + 1), first_line
end

function AirPlayHTTP.try_parse_response(buffer)
  local response, rest, first_line = AirPlayHTTP.split_message(buffer)
  if not response then return nil, rest end
  response.protocol, response.status_text = first_line:match("^(%S+)%s+(.+)$")
  response.status = tonumber((response.status_text or ""):match("^(%d+)")) or 0
  return response, rest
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
  local request, rest, first_line = AirPlayHTTP.split_message(buffer)
  if not request then return nil, rest end
  request.method, request.path, request.protocol = first_line:match("^(%S+)%s+(%S+)%s+(%S+)$")
  if not request.method then return nil, nil end
  return request, rest
end

local AirPlayControlClient = {}
local AirPlayEventChannelClient = {}
local AirPlayDataChannelClient = {}

-- The event and data channels differ only in what they do with a connection.
local function connect_channel(self, label, connected)
  assert(type(self.host) == "string" and self.host ~= "", label .. " host is required")
  assert(type(self.port) == "number", label .. " port is required")
  self.closed = false

  if self.transport then
    if self.on_connected then self.on_connected(self) end
    return self
  end

  local function lost(reason)
    if self.closed then return end
    if self.on_error then self.on_error(reason) end
    self:release_runtime_state(true)
  end

  return TCP.connect(self, label, {
    connected = function(tcp_client)
      self.transport = tcp_client
      if self.on_connected then self.on_connected(self) end
      if connected then connected() end
    end,
    read = function(data)
      if self.on_activity then self.on_activity("read") end
      self:receive(data)
    end,
    failed = function(err)
      if self.on_error then self.on_error(err) end
      self:close()
    end,
    disconnected = function(err_code, err_msg) lost(err_msg or err_code or "disconnect") end,
    error = function(err_code, err_msg)
      if not self.closed then
        Log.error(label .. " TCP error: code=" .. tostring(err_code) .. " message=" .. tostring(err_msg))
      end
      lost(err_msg or err_code)
    end,
  })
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
  return connect_channel(self, "AirPlay data channel", function() self:send_bootstrap() end)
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
    if size > AirPlay.max_data_frame_bytes then
      error("AirPlay data channel frame declares " .. size .. " bytes, above the " ..
        AirPlay.max_data_frame_bytes .. " byte limit")
    end
    if #self.buffer < size then
      return
    end
    local frame = self.buffer:sub(1, size)
    self.buffer = self.buffer:sub(size + 1)
    local message_type = frame:sub(5, 16):gsub("%z+$", "")
    local seqno_bytes = frame:sub(21, 28)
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
          local message = PB.message(raw_message)
          local ok_update, update = pcall(PB.extract_protocol_update, message)
          if ok_update and update and C4Driver and C4Driver.handle_airplay_mrp_update then
            C4Driver.handle_airplay_mrp_update(update)
          end
          if PB.varint_field(message, 1) == 15 then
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
  TCP.close(self)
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
  return connect_channel(self, "AirPlay event channel")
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
  TCP.close(self)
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

function AirPlayControlClient:set_state(state, detail)
  if self.state ~= state then
    Log.debug("AirPlay control state: " .. tostring(self.state) .. " -> " .. tostring(state) ..
      (detail and (": " .. tostring(detail)) or ""))
    self.state = state
  end
  self.state_detail = detail
  if self.on_state then
    self.on_state(state, detail)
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
    sessionUUID = PB.uuid(self.crypto),
    name = "Control4",
  })
end

function AirPlayControlClient:build_data_setup_plist()
  self.data_seed = self:random_u32()
  return BPlist.encode({
    streams = {
      {
        controlType = 2,
        channelID = PB.uuid(self.crypto),
        seed = self.data_seed,
        clientUUID = PB.uuid(self.crypto),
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

  self.connecting = true
  return TCP.connect(self, "AirPlay control", {
    connected = function(tcp_client)
      Refused.note_connected(AirPlay, "AirPlay control")
      self:on_connected(tcp_client)
    end,
    read = function(data) self:receive(data) end,
    failed = function(err)
      self:set_state("ERROR", tostring(err))
      if self.on_error then self.on_error(err) end
      self:close()
    end,
    disconnected = function(err_code, err_msg)
      self.connecting = false
      self.connected = false
      self:set_state("DISCONNECTED")
      if self.closed then return end
      if self.on_disconnect then self.on_disconnect(err_msg or err_code) end
      self:release_runtime_state(false)
    end,
    error = function(err_code, err_msg)
      if self.closed then return end
      -- Counter lives on AirPlay, not self: the monitor builds a fresh control
      -- client per retry.
      Refused.note_error(AirPlay, "AirPlay control", err_code, err_msg)
      self.connecting = false
      self.connected = false
      self:set_state("ERROR", tostring(err_code) .. " " .. tostring(err_msg))
      if self.on_error then self.on_error(err_msg or err_code) end
      self:close()
    end,
  })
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
  TCP.close(self)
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

return {
  AirPlay = AirPlay,
  AirPlayHTTP = AirPlayHTTP,
  AirPlayControlClient = AirPlayControlClient,
  AirPlayDataChannelClient = AirPlayDataChannelClient,
}
