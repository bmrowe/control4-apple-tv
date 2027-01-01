local shared = require("apple_tv.shared")
local Driver, C4Driver, has_c4, Log = shared.Driver, shared.C4Driver, shared.has_c4, shared.Log
local Storage = require("apple_tv.storage").Storage
local Companion = require("apple_tv.companion").Companion
local C4MiniApps = require("apple_tv.mini_apps").C4MiniApps

local DRIVER_VARIABLES = {
  { "POWERED_ON", "BOOL" }, { "DISPLAY_STATE", "STRING" }, { "PLAY_STATE", "STRING" },
  { "CURRENT_APP", "STRING" }, { "CURRENT_APP_ID", "STRING" }, { "TITLE", "STRING" },
  { "ARTIST", "STRING" }, { "ALBUM", "STRING" }, { "SERIES", "STRING" }, { "CONNECTED", "BOOL" },
  { "AUTO_ROOM_OFF_PENDING", "BOOL" }, { "AUTO_ROOM_OFF_ROOM_ID", "NUMBER" },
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
    local value = C4Driver.variables[name] or (var_type == "STRING" and "" or "0")
    pcall(C4.AddVariable, C4, name, value, var_type, true, false)
    if C4.SetVariable then pcall(C4.SetVariable, C4, name, value) end
  end
  C4Driver.variables_added = true
end

local function fire_event(name)
  if has_c4() and C4.FireEvent then
    local ok, err = pcall(C4.FireEvent, C4, name)
    if not ok then Log.error("Could not fire " .. name .. ": " .. tostring(err)) end
  end
end

local DISPLAY_STATES = { "Asleep", "Screensaver", "Awake", "Home Screen" }
local DISPLAY_EVENTS = { [2] = "Screensaver Started", [4] = "Home Screen Shown" }

function C4Driver.set_attention_state(state)
  local display = DISPLAY_STATES[state]
  if state == Companion.attention_state or not display then
    C4Driver.auto_room_off.report(state)
    return
  end
  local previous = Companion.attention_state
  Companion.attention_state = state
  C4Driver.update_property("Display State", display)
  C4Driver.set_variable("DISPLAY_STATE", display)
  C4Driver.set_variable("POWERED_ON", state ~= 1)
  if C4Driver.MSP then C4Driver.MSP.publish() end
  C4Driver.players.display_changed(state)
  C4Driver.auto_room_off.report(state)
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
    C4Driver.auto_room_off.suspend()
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
function C4Driver.asset_url(path)
  if not C4Driver.file_stem and has_c4() and C4.GetDriverFileName then
    local ok, file = pcall(C4.GetDriverFileName, C4)
    if ok and type(file) == "string" and file ~= "" then C4Driver.file_stem = file:gsub("%.c4z$", "") end
  end
  return "controller://driver/" .. (C4Driver.file_stem or "control4_apple_tv") .. "/" .. path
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

local MSP = { proxy = PLAYER_PROXY, switch = 5002, direct = 5003, switch_input = 1002, direct_input = 1003, icon_queue = {},
  icon_queued = {}, icon_missing = {}, proxy_ids = {} }
C4Driver.MSP = MSP

function MSP.forget_lookups()
  MSP.proxy_ids = {}
  C4Driver.is_media_service = nil
  C4Driver.file_stem = nil
end

function C4Driver.media_service()
  if C4Driver.is_media_service ~= nil then return C4Driver.is_media_service end
  if not (has_c4() and C4.GetCapability) then return false end
  local ok, value = pcall(C4.GetCapability, C4, "apple_tv_media_service")
  if not ok then return false end
  C4Driver.is_media_service = string.upper(tostring(value or "")) == "TRUE"
  return C4Driver.is_media_service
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
  if MSP.proxy_ids[binding] then return MSP.proxy_ids[binding] end
  if not (has_c4() and C4.GetBoundConsumerDevices and C4.GetDeviceID) then return nil end
  local ok, consumers = pcall(function() return C4:GetBoundConsumerDevices(C4:GetDeviceID(), binding) end)
  local id = ok and type(consumers) == "table" and next(consumers) or nil
  MSP.proxy_ids[binding] = tonumber(id)
  return MSP.proxy_ids[binding]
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
  local function ensure_link(source, name, output, input)
    local function linked()
      local ok, provider = pcall(C4.GetBoundProviderDevice, C4, switch, input)
      return ok and tonumber(provider) == source
    end
    if not linked() then
      local ok, err = pcall(C4.Bind, C4, source, output, switch, input, "HDMI")
      Log.output("App Switcher " .. name .. " link: " ..
        (not ok and "failed, " .. tostring(err) or linked() and "connected" or "requested, not confirmed yet"))
    end
  end
  ensure_link(player, "video", 2002, MSP.switch_input)
  ensure_link(player, "audio", 4002, 3002)
  local direct = MSP.proxy_id(MSP.direct)
  if direct then
    ensure_link(direct, "direct video", 2003, MSP.direct_input)
    ensure_link(direct, "direct audio", 4003, 3003)
  end
end

function MSP.is_own_device(device_id)
  device_id = tonumber(device_id)
  return device_id ~= nil and device_id ~= 0 and
    (device_id == MSP.proxy_id(MSP.proxy) or device_id == MSP.proxy_id(MSP.switch) or
     (MSP.direct_enabled() and device_id == MSP.proxy_id(MSP.direct)))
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
  local banner, detail = C4Driver.repair.banner()
  if banner then
    return { title = banner, subtitle = detail, album = "", app = "", image = MSP.fallback_art() }
  end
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
  if not C4Driver.players.has_app() then
    return { title = "Apple TV", subtitle = "", album = "", app = "", image = MSP.fallback_art() }
  end
  return { title = app_name ~= "" and app_name or "Apple TV", subtitle = app_name ~= "" and "Apple TV" or "",
    album = "", app = app_name, image = app_art }
end

function MSP.publish_queue(np, nav_id, room_id)
  local item = "<item>" .. MSP.tag("id", 1) .. MSP.tag("mediatype", "music") .. MSP.tag("Title", np.title) ..
    MSP.tag("SubTitle", np.subtitle) .. MSP.tag("ImageUrl", np.image) ..
    '<image_list width="512" height="512">' .. MSP.escape(np.image) .. "</image_list></item>"
  MSP.send_event("QueueChanged", MSP.tag("NowPlayingIndex", 1) .. "<List>" .. item .. "</List>" ..
    "<NowPlaying><can_shuffle>false</can_shuffle><can_repeat>false</can_repeat></NowPlaying>", nav_id, room_id)
end

function MSP.publish_dashboard(nav_id, room_id)
  local playing = Companion.proxy_play_state == "PLAY"
  MSP.send_event("DashboardChanged", MSP.tag("Items", playing and "SkipRev Pause SkipFwd" or "SkipRev Play SkipFwd"),
    nav_id, room_id)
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
  if MSP.holding and not force then
    MSP.held = true
    return
  end
  local np = MSP.now_playing()
  local key = table.concat({ np.title, np.subtitle, np.album, np.app, np.image,
    tostring(Companion.proxy_play_state) }, "\n")
  if key == MSP.key and not force then return end
  MSP.key = key
  MSP.publish_room_bars(np)
  MSP.publish_queue(np)
  MSP.publish_dashboard()
end

function MSP.publish_once(apply)
  MSP.holding = true
  local ok, err = pcall(apply)
  MSP.holding = false
  local held = MSP.held
  MSP.held = nil
  if held then MSP.publish() end
  if not ok then error(err, 0) end
end

function MSP.direct_enabled()
  local mode = Properties and Properties["Watch Menu Options"]
  return (mode == "Both" or mode == "Direct Selection Only") and C4Driver.media_service()
end

local function has_source(sources, id)
  return id and (sources[id] or sources[tostring(id)])
end

local function watch_visible(room, device, visible)
  C4:SendToDevice(room, "SET_DEVICE_HIDDEN_STATE", {
    PROXY_GROUP = "OrderedWatchList", DEVICE_ID = device, IS_HIDDEN = not visible,
  })
end

function MSP.configure_watch(mode, initializing)
  if not C4Driver.media_service() then return end
  local player, direct = MSP.proxy_id(MSP.proxy), MSP.proxy_id(MSP.direct)
  if not player then return end
  if not direct and mode ~= "Apps Only" then
    Log.error("Direct Watch source missing. Keeping the app picker available.")
  end
  if not (C4.RoomGetVideoDevices and C4.GetDevicesByC4iName) then
    Log.error("Cannot read video sources. Set Watch visibility in Navigator.")
    return
  end
  local applied = Driver.state.watch_rooms or {}
  local selection = table.concat({player, direct or 0, mode}, ":")
  local changed = false
  for id in pairs(C4:GetDevicesByC4iName("roomdevice.c4i") or {}) do
    local room, key = tonumber(id), tostring(id)
    local sources = C4:RoomGetVideoDevices(room)
    if sources and has_source(sources, player) and applied[key] ~= selection then
      if has_source(sources, direct) then
        if mode ~= "Apps Only" or applied[key] then
          watch_visible(room, player, mode ~= "Direct Selection Only")
        end
        watch_visible(room, direct, mode ~= "Apps Only")
        applied[key] = selection
        changed = true
      elseif not direct and not initializing and mode == "Direct Selection Only" then
        watch_visible(room, player, true)
      end
    end
  end
  if changed then
    Driver.state.watch_rooms = applied
    Storage.save(Driver.state)
  end
end

local function schedule_direct_watch_handoff(room, source)
  if not MSP.direct_enabled() then return end
  local direct = MSP.proxy_id(MSP.direct)
  if not direct or tonumber(source) ~= direct then return end
  local timer = "AppleTV_direct_" .. room
  local pending = C4MiniApps.active_handoff_timers
  pending[timer] = true
  SetTimer(timer, 500, function()
    pending[timer] = nil
    if not MSP.direct_enabled() or tonumber(C4MiniApps.room_sources[room]) ~= direct then return end
    local ok, current = pcall(C4.GetDeviceVariable, C4, room, 1000)
    local player = MSP.proxy_id(MSP.proxy)
    if not ok or tonumber(current) ~= direct or not player then return end
    C4:SendToDevice(room, "SELECT_VIDEO_DEVICE", { deviceid = player })
    C4Driver.send_remote_button("WAKE")
    C4MiniApps.verify_room_selection(room, player, "direct Watch selection")
  end)
end

function MSP.room_source_changed(room_id, device_id)
  schedule_direct_watch_handoff(room_id, device_id)
  C4Driver.auto_room_off.source_changed(room_id, device_id)
  if C4Driver.media_service() and MSP.is_own_device(device_id) then
    MSP.room_bar(MSP.now_playing(), room_id)
  end
end

function MSP.room_audio_changed(room_id, device_id)
  if not MSP.direct_enabled() then return end
  local player = MSP.proxy_id(MSP.proxy)
  if not player or tonumber(device_id) ~= player then return end
  local ok, video = pcall(C4.GetDeviceVariable, C4, room_id, C4MiniApps.ROOM_VIDEO_DEVICE)
  if not ok or tonumber(video) ~= player then return end
  C4:SendToDevice(room_id, "SELECT_VIDEO_DEVICE", { deviceid = player })
end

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

function MSP.repair_list()
  local items = {}
  for _, row in ipairs(C4Driver.repair.rows()) do
    items[#items + 1] = "<item>" .. MSP.tag("id", "repair:" .. row[1]) .. MSP.tag("title", row[2]) ..
      MSP.tag("subtitle", row[3]) .. MSP.tag("default_action", "OpenApp") .. "</item>"
  end
  return "<List>" .. table.concat(items) .. "</List>"
end

function MSP.browse_list()
  if C4Driver.repair.lost then return MSP.repair_list() end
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
  pcall(C4Driver.connect_companion_if_needed)
  pcall(C4Driver.ensure_airplay_monitor_for_room, "room selected")
end

function MSP.proxy_command(command, params, args)
  params = params or {}
  if command == "Browse" then
    MSP.data_received(params, MSP.browse_list())
  elseif command == "OpenApp" then
    local id = (args or {}).id or MSP.nav_args(params).id
    local choice = tostring(id or ""):match("^repair:(%w+)$")
    if choice then
      MSP.data_received(params, MSP.tag("NextScreen", C4Driver.repair_pick(choice)))
      return nil
    end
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
    local np = MSP.now_playing()
    MSP.room_bar(np, params.ROOMID)
    MSP.publish_queue(np, params.NAVID, params.ROOMID)
    MSP.publish_dashboard(params.NAVID, params.ROOMID)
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
    if tonumber(params.INPUT) == MSP.switch_input or tonumber(params.INPUT) == MSP.direct_input then
      MSP.room_selected()
      MSP.publish(true)
      return nil
    end
  end
  return C4MiniApps.handle_proxy_command(MSP.switch, command, params)
end

-- Halo and iOS ignore this for a media_player device; other UIs may not.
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

function C4Driver.set_playback_state(state)
  if state == 0 or state == Companion.playback_state then return end
  local stop_changed = (state == 3) ~= (Companion.playback_state == 3)
  Companion.playback_state = state
  C4Driver.update_property("Play State", PLAY_STATE_NAMES[state] or tostring(state))
  C4Driver.set_variable("PLAY_STATE", PLAY_STATE_NAMES[state] or tostring(state))
  local proxy_state = PROXY_PLAY_STATES[state] or "STOP"
  if proxy_state ~= Companion.proxy_play_state then
    Companion.proxy_play_state = proxy_state
    C4Driver.auto_room_off.playback_changed()
    if C4Driver.media_service() then MSP.publish() else send_to_player_proxy(proxy_state) end
    fire_event(PROXY_PLAY_EVENTS[proxy_state])
  end
  if stop_changed then C4Driver.publish_now_playing() end
end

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
  if changed.media_controls then C4Driver.players.controls_changed() end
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
  local previous = Companion.proxy_play_state
  MSP.publish_once(function() C4Driver.players.update(update) end)
  if previous == Companion.proxy_play_state and (update.playback_state or (update.client and update.event)) then
    C4Driver.auto_room_off.playback_changed()
  end
end

function C4Driver.merge_now_playing(current, update)
  current = current or {}
  local merged = {}
  if update.partial then
    if update.item_id and current.item_id and update.item_id ~= current.item_id then return nil end
    for _, field in ipairs(NOW_PLAYING_FIELDS) do
      merged[field] = update[field] ~= nil and update[field] or current[field]
    end
    return merged
  end
  if not (update.title or update.artist or update.album) then return nil end
  for _, field in ipairs(NOW_PLAYING_FIELDS) do merged[field] = update[field] end
  if update.item_id and update.item_id == current.item_id then
    merged.artwork_url = merged.artwork_url or current.artwork_url
  end
  return merged
end

function C4Driver.apply_airplay_mrp_update(update)
  if update.app_bundle or update.app_name then
    local identifier = update.app_bundle or update.app_name
    local changed_app = not Companion.current_app or Companion.current_app.identifier ~= identifier
    Companion.current_app = {
      identifier = identifier,
      name = Companion.app_name_for_bundle(identifier) or update.app_name or identifier,
    }
    C4Driver.publish_current_app()
    local pending = Companion.launch.pending
    if changed_app or (pending and pending.target == identifier) then
      C4Driver.note_current_app_observed(identifier)
    end
    if changed_app and not (update.title or update.artist or update.album) then
      Companion.now_playing = {}
      C4Driver.publish_now_playing()
    end
  end
  local now_playing = C4Driver.merge_now_playing(Companion.now_playing, update)
  if now_playing then
    Companion.now_playing = now_playing
    C4Driver.publish_now_playing()
  end
  if update.playback_state ~= nil then
    C4Driver.set_playback_state(update.playback_state)
  end
end

return {
  display_states = DISPLAY_STATES,
  fire_event = fire_event,
  send_to_player_proxy = send_to_player_proxy,
  MSP = MSP,
}
