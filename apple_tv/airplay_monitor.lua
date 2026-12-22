-- Keeps the now playing connection up while a room is watching.

local shared = require("apple_tv.shared")
local Driver, C4Driver, has_c4, Log = shared.Driver, shared.C4Driver, shared.has_c4, shared.Log
local MDNS = require("apple_tv.mdns").MDNS
local Crypto = require("apple_tv.crypto").Crypto
local storage = require("apple_tv.storage")
local Storage, Credentials = storage.Storage, storage.Credentials
local airplay = require("apple_tv.airplay")
local AirPlay, AirPlayControlClient = airplay.AirPlay, airplay.AirPlayControlClient
local Companion = require("apple_tv.companion").Companion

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
