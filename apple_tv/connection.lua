-- Pairing, credentials and the Companion connection, with its watchdog.

local shared = require("apple_tv.shared")
local Driver, C4Driver, has_c4, clock_ms = shared.Driver, shared.C4Driver, shared.has_c4, shared.clock_ms
local Log = shared.Log
local MDNS = require("apple_tv.mdns").MDNS
local crypto = require("apple_tv.crypto")
local Crypto, OpenSSLCrypto = crypto.Crypto, crypto.OpenSSLCrypto
local storage = require("apple_tv.storage")
local Storage, Credentials = storage.Storage, storage.Credentials
local AirPlay = require("apple_tv.airplay").AirPlay
local Companion = require("apple_tv.companion").Companion
local CompanionClient = require("apple_tv.companion_client").CompanionClient
local C4MiniApps = require("apple_tv.mini_apps").C4MiniApps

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

function C4Driver.import_credentials(detail_string)
  assert(type(detail_string) == "string" and detail_string ~= "", "Companion credentials are required")
  local credentials = Credentials.parse(detail_string)
  local canonical = Credentials.stringify(credentials)

  C4Driver.clear_repair()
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
  C4Driver.clear_repair()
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

-- Late init replays every property, so only later edits count.
function C4Driver.on_address_changed(host)
  if not C4Driver.properties_replayed then return end
  local client = Companion.client
  if client and client.host == host then return end
  local reconnect = client ~= nil and client.credentials ~= nil
  local monitoring = AirPlay.monitor_enabled
  Log.debug("Apple TV Address changed; dropping connections to the old address")
  C4Driver.clear_repair()
  C4Driver.disconnect_companion()
  C4Driver.pairing_target = nil
  AirPlay.port = nil
  AirPlay.txt = {}
  if not host or host == "" then return end
  if reconnect then C4Driver.connect_companion() end
  if monitoring then C4Driver.schedule_airplay_monitor_start("address changed") end
end

function C4Driver.ensure_companion_client_if_paired()
  if Companion.credentials or (Driver.state and Driver.state.companion_credentials) then
    C4Driver.ensure_companion_client()
  end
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
  local client
  client = CompanionClient.new({
    host = host,
    port = MDNS.cached_port(host),
    credentials = options.credentials,
    crypto = Crypto,
    on_state = function(state, detail)
      C4Driver.set_connection_state(detail and (state .. ": " .. detail) or state)
      C4Driver.note_companion_session(state)
      C4Driver.note_pairing_state(client, state)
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

function C4Driver.connect_companion_if_needed()
  if not Companion.client or Companion.client:needs_reconnect() then
    C4Driver.connect_companion()
  end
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
      local repairing = C4Driver.repair.active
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
      if repairing then C4Driver.connect_companion() end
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
  C4Driver.cancel_timer(C4Driver.project_refresh_timer)
  C4Driver.cancel_timer(C4Driver.repair.timer)
  C4Driver.cancel_timer(Companion.launch.timer)
  C4Driver.cancel_timer(Companion.menu_tap_timer)
  C4Driver.cancel_timer(Companion.hold_timer)
  C4Driver.cancel_timer(Companion.hold_release_timer)
  MDNS.cancel_all()
end
