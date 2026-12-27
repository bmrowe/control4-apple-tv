-- The Companion connection.

local shared = require("apple_tv.shared")
local Driver, C4Driver, has_c4, clock_ms = shared.Driver, shared.C4Driver, shared.has_c4, shared.clock_ms
local Log, Refused, Bytes = shared.Log, shared.Refused, shared.Bytes
local codecs = require("apple_tv.codecs")
local CompanionFrame, OPACK = codecs.CompanionFrame, codecs.OPACK
local crypto = require("apple_tv.crypto")
local Crypto, optional_crypto_method = crypto.Crypto, crypto.optional_crypto_method
local OpenSSLCrypto = crypto.OpenSSLCrypto
local pairing = require("apple_tv.pairing")
local PairVerify, PairSetup = pairing.PairVerify, pairing.PairSetup
local session = require("apple_tv.session")
local CompanionSession, enforce_buffer_limit = session.CompanionSession, session.enforce_buffer_limit
local TCP = session.TCP
local Companion = require("apple_tv.companion").Companion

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

function CompanionClient:set_state(state, detail)
  Log.debug("Companion state: " .. tostring(self.state) .. " -> " .. tostring(state) ..
    (detail and (": " .. tostring(detail)) or ""))
  self.state = state
  self.state_detail = detail
  if self.on_state then
    self.on_state(state, detail)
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
  TCP.close(self)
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

  local function lost(state, detail)
    self:clear_runtime_state({ clear_pending_commands = false })
    self:set_state(state, detail)
  end

  self.connecting = true
  return TCP.connect(self, "Companion", {
    connected = function(tcp_client) self:on_connected(tcp_client) end,
    read = function(data)
      self:mark_rx()
      self:receive(data)
    end,
    failed = function(err)
      pcall(TCP.close, self)
      lost("ERROR", tostring(err))
    end,
    disconnected = function(err_code, err_msg)
      lost("DISCONNECTED", (err_code and err_code ~= 0) and tostring(err_msg) or nil)
    end,
    error = function(err_code, err_msg)
      Refused.note_error(self, "Companion", err_code, err_msg)
      lost("ERROR", tostring(err_code) .. " " .. tostring(err_msg))
      if Refused.matches(err_code) and self.on_connection_refused then
        self.on_connection_refused(self, err_code, err_msg)
      end
    end,
  })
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

-- tvOS can do without these, so a rejection moves on rather than stalling startup.
function CompanionClient:send_startup_request(identifier, content)
  return self:send_opack(identifier, content, 2, function()
    self:send_next_startup_step()
  end, function()
    Log.debug("Companion startup continuing without " .. identifier)
    self:send_next_startup_step()
  end)
end

function CompanionClient:send_system_info()
  return self:send_startup_request("_systemInfo", self:system_info_content())
end

-- Companion has no protocol-level ping. _systemInfo is the cheapest request the
-- Apple TV answers and is a pure announcement, so repeating it changes nothing.
function CompanionClient:send_keepalive()
  if not self:is_ready_for_commands() then return false end
  self.keepalive_sent_at_ms = self:now_ms()
  local ok, err = pcall(function()
    -- Any response, even a rejection, proves the Apple TV is alive.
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
  return self:send_startup_request("_touchStart", { _height = 1000, _tFl = 0, _width = 1000 })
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
  end, function(message)
    -- Raised so the receive path closes the socket and the next command reconnects.
    error("_sessionStart rejected: " .. tostring(message._em))
  end, request)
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
  self:send_startup_request("_tiStart", {})
end

function CompanionClient:subscribe_initial_events()
  Companion.media_flags = nil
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
  if frame.frame_type == CompanionFrame.U_OPACK or frame.frame_type == CompanionFrame.E_OPACK then
    return self:handle_message(OPACK.decode(frame.payload))
  end
  if self.verifier and self:handle_pair_verify_frame(frame) then return end
  if self.pair_setup and self:handle_pair_setup_frame(frame) then return end
  Log.debug("unhandled Companion frame type " .. tostring(frame.frame_type))
end

function CompanionClient:handle_pair_verify_frame(frame)
  if frame.frame_type ~= CompanionFrame.PV_NEXT then return false end

  -- Raised so the receive path closes the socket.
  local code = PairVerify.error_code(frame.payload)
  if code then
    self.pairing_rejected = code == PairVerify.ERROR_AUTHENTICATION
    error("Apple TV refused Pair-Verify: error " .. tostring(code))
  end

  if self.state == "PAIR_VERIFY_STARTED" then
    Log.debug("Pair-Verify M2 received: finishing Pair-Verify")
    local ok, next_frame, keys = pcall(self.verifier.finish, self.verifier, frame)
    if not ok then
      self.pairing_rejected = tostring(next_frame):find(Crypto.IDENTITY_MISMATCH, 1, true) ~= nil
      error(next_frame, 0)
    end
    self:send_raw(next_frame)
    self.pending_pair_verify_keys = keys
    self:set_state("PAIR_VERIFY_M3_SENT")
    return true
  end

  if self.state == "PAIR_VERIFY_M3_SENT" then
    Log.debug("Pair-Verify M4 received: enabling encrypted session")
    local keys = assert(self.pending_pair_verify_keys, "missing Pair-Verify session keys")
    self.pending_pair_verify_keys = nil
    self.verifier = nil
    self:enable_session(keys)
    return true
  end
  return false
end

function CompanionClient:fail_pair_setup(step, err)
  Log.error("Pair-Setup " .. step .. " failed: " .. tostring(err))
  self:set_state("PAIR_SETUP_FAILED", tostring(err))
end

function CompanionClient:handle_pair_setup_frame(frame)
  local is_next = frame.frame_type == CompanionFrame.PS_NEXT

  if self.state == "PAIR_SETUP_M1_SENT" and (is_next or frame.frame_type == CompanionFrame.PS_START) then
    local salt, B_bytes = self.pair_setup:handle_m2(frame)
    if self.on_pair_setup_m2 then self.on_pair_setup_m2(salt, B_bytes) end
    self:set_state("PAIR_SETUP_AWAITING_PIN")
    return true
  end

  if self.state == "PAIR_SETUP_M3_SENT" and is_next then
    local ok, err = pcall(self.pair_setup.handle_m4, self.pair_setup, frame)
    if not ok then
      self:fail_pair_setup("M4", err)
      return true
    end
    local m5_ok, m5_frame = pcall(self.pair_setup.compute_m5, self.pair_setup)
    if not m5_ok then
      self:fail_pair_setup("M5 compute", m5_frame)
      return true
    end
    self:send_raw(m5_frame)
    self:set_state("PAIR_SETUP_M5_SENT")
    return true
  end

  if self.state == "PAIR_SETUP_M5_SENT" and is_next then
    local ok, result = pcall(self.pair_setup.handle_m6, self.pair_setup, frame)
    if not ok then
      self:fail_pair_setup("M6", result)
      return true
    end
    self.credentials = result
    if self.on_paired then self.on_paired(result) end
    self:set_state("PAIR_SETUP_COMPLETE")
    Log.debug("Pair-Setup complete: credentials available")
    return true
  end
  return false
end

function CompanionClient:handle_message(message)
  if Log.is_debug() then
    Log.debug("Companion OPACK message: id=" .. tostring(message._i) ..
      " type=" .. tostring(message._t) ..
      " xid=" .. tostring(message._x))
  end
  if message._t == 3 and message._x ~= nil then
    self:handle_response(message)
  end
  if self.on_message then
    self.on_message(message)
  end
end

function CompanionClient:handle_response(message)
  local pending = self.pending_responses[message._x]
  if not pending then
    Log.debug("Companion response without pending request: xid=" .. tostring(message._x))
    return
  end
  self.pending_responses[message._x] = nil
  if message._i == nil then
    message._i = pending.identifier
  end
  if message._em ~= nil then
    -- One refused command says nothing about the session, so its state stays put.
    Log.error("Companion command failed: " .. tostring(pending.identifier) .. ": " .. tostring(message._em))
    if pending.on_error then pending.on_error(message) end
  elseif pending.on_response then
    pending.on_response(message)
  end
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
    self:fail_pair_setup("M3 compute", m3_frame)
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
  local frame = self.session and self.session:encode_frame(CompanionFrame.E_OPACK, payload)
    or CompanionFrame.encode(CompanionFrame.E_OPACK, payload)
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

function CompanionClient:needs_reconnect()
  return self.state == "DISCONNECTED" or self.state == "ERROR"
end

function CompanionClient:queue_pending_command(item)
  self.pending_commands = self.pending_commands or {}
  if item.identifier == "_hidC" and not item.keep_queued and type(item.content) == "table" then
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
    keep_queued = options.keep_queued,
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

return {
  CompanionClient = CompanionClient,
}
