-- Control4 entry points: commands, properties, events and lifecycle. The work is
-- in apple_tv/, which also loads outside Control4 for the tests.

-- An update can reload this file in the same Lua state; don't keep old modules.
for name in pairs(package and package.loaded or {}) do
  if type(name) == "string" and name:find("^apple_tv%.") then package.loaded[name] = nil end
end

local shared = require("apple_tv.shared")
local Driver, C4Driver, has_c4, Log = shared.Driver, shared.C4Driver, shared.has_c4, shared.Log
local Refused, Bytes = shared.Refused, shared.Bytes
local MDNS = require("apple_tv.mdns").MDNS
local codecs = require("apple_tv.codecs")
local TLV8, CompanionFrame, OPACK = codecs.TLV8, codecs.CompanionFrame, codecs.OPACK
local BPlist = require("apple_tv.bplist").BPlist
local primitives = require("apple_tv.primitives")
local ChaCha20Poly1305Pure, SRP = primitives.ChaCha20Poly1305Pure, primitives.SRP
local X25519Pure, Ed25519Pure = primitives.X25519Pure, primitives.Ed25519Pure
local crypto = require("apple_tv.crypto")
local Crypto, OpenSSLCrypto = crypto.Crypto, crypto.OpenSSLCrypto
local storage = require("apple_tv.storage")
local Storage, Credentials = storage.Storage, storage.Credentials
local PB = require("apple_tv.protobuf").PB
local pairing = require("apple_tv.pairing")
local PairVerify, PairSetup = pairing.PairVerify, pairing.PairSetup
local session = require("apple_tv.session")
local CompanionSession, HAPSession = session.CompanionSession, session.HAPSession
local airplay = require("apple_tv.airplay")
local AirPlay, AirPlayHTTP = airplay.AirPlay, airplay.AirPlayHTTP
local AirPlayControlClient, AirPlayDataChannelClient = airplay.AirPlayControlClient, airplay.AirPlayDataChannelClient
local Companion = require("apple_tv.companion").Companion
local CompanionClient = require("apple_tv.companion_client").CompanionClient
local C4MiniApps = require("apple_tv.mini_apps").C4MiniApps
local MSP = require("apple_tv.now_playing").MSP
local Voice = require("apple_tv.voice").Voice
require("apple_tv.launch")
require("apple_tv.airplay_monitor")
require("apple_tv.buttons")
require("apple_tv.connection")
require("apple_tv.repair")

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

C4Driver.PROJECT_EVENTS = { "OnPIP", "OnItemAdded", "OnItemRemoved" }
C4Driver.project_refresh_timer = "AppleTV_project_refresh"

function C4Driver.watch_project(watch)
  local register = has_c4() and (watch and C4.RegisterSystemEvent or C4.UnregisterSystemEvent)
  if not register then return end
  for _, name in ipairs(C4Driver.PROJECT_EVENTS) do
    local event = C4SystemEvents and C4SystemEvents[name]
    if event then pcall(register, C4, event, 0) end
  end
end

function C4Driver.refresh_project()
  MSP.forget_lookups()
  C4MiniApps.register_rooms()
  if not Voice.enabled() then C4MiniApps.refresh_native_apple_tv_drivers() end
end

-- Adding one device raises an event per item, so wait for them to settle.
function C4Driver.schedule_project_refresh()
  if type(SetTimer) == "function" then
    SetTimer(C4Driver.project_refresh_timer, 2000, C4Driver.refresh_project)
  end
end

function C4Driver.late_init()
  MSP.forget_lookups()
  C4Driver.watch_project(true)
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
  C4Driver.watch_project(false)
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

OPC.Apple_TV_Address = function(value)
  C4Driver.on_address_changed(value)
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
for _, name in ipairs(C4Driver.PROJECT_EVENTS) do
  OSE[name] = function() C4Driver.schedule_project_refresh() end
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
