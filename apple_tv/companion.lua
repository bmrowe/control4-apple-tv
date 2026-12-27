-- Companion state, requests, app matching and buttons.

local Log = require("apple_tv.shared").Log
local codecs = require("apple_tv.codecs")
local CompanionFrame, OPACK = codecs.CompanionFrame, codecs.OPACK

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
  local frame = session and session:encode_frame(CompanionFrame.E_OPACK, payload)
    or CompanionFrame.encode(CompanionFrame.E_OPACK, payload)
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

  if message._i == "_iMC" and tonumber(content._mcF) then
    Companion.media_flags = tonumber(content._mcF)
    Log.debug("Companion media controls: " .. string.format("0x%04X", Companion.media_flags))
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

-- Media commands that act as buttons: what to send on press and on release.
local MEDIA_BUTTONS = {
  FAST_FORWARD = { 8, 9 },
  REWIND = { 10, 11 },
  NEXT_TRACK = { 3 },
  PREVIOUS_TRACK = { 4 },
}

function Companion.button(name, state, options)
  if MEDIA_BUTTONS[name] then
    local media = MEDIA_BUTTONS[name][state or 2]
    return media and Companion.send_opack("_mcc", { _mcc = media }, 2, options) or nil
  end
  local command = HID_COMMANDS[name]
  assert(command, "unsupported HID command: " .. tostring(name))
  return Companion.send_opack("_hidC", {
    _hidC = command,
    _hBtS = state or 2,
  }, 2, options)
end

local MEDIA_CONTROL_COMMANDS = { PLAY = 1, PAUSE = 2 }

function Companion.media_control(name, options)
  local command = MEDIA_CONTROL_COMMANDS[name]
  assert(command, "unsupported media control command: " .. tostring(name))
  return Companion.send_opack("_mcc", { _mcc = command }, 2, options)
end

-- The Apple TV reports which media controls the current app offers.
local MEDIA_FLAGS = { FAST_FORWARD = 0x10, REWIND = 0x20, SKIP_FORWARD = 0x200, SKIP_BACKWARD = 0x400 }

function Companion.supports_media(name)
  return math.floor((Companion.media_flags or 0) / MEDIA_FLAGS[name]) % 2 == 1
end

function Companion.skip(seconds, options)
  return Companion.send_opack("_mcc", { _mcc = 7, _skpS = OPACK.double(seconds) }, 2, options)
end

function Companion.button_action(name, action, options)
  action = string.lower(tostring(action or "single"))
  if action == "singletap" or action == "tap" or action == "single" or action == "" then
    return { Companion.button(name, 1, options), Companion.button(name, 2, options) }
  end
  if action == "doubletap" or action == "double" then
    local repeated = { keep_queued = true }
    for key, value in pairs(options or {}) do repeated[key] = value end
    return {
      Companion.button(name, 1, options),
      Companion.button(name, 2, repeated),
      Companion.button(name, 1, repeated),
      Companion.button(name, 2, repeated),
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

return {
  Companion = Companion,
}
