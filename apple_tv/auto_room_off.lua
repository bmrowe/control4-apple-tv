local shared = require("apple_tv.shared")
local Driver, Log = shared.C4Driver, shared.Log
local Companion = require("apple_tv.companion").Companion
local Mini = require("apple_tv.mini_apps").C4MiniApps
local feedback = require("apple_tv.now_playing")

local Auto = {}
Driver.auto_room_off = Auto

local observed, suspended, rooms = nil, nil, {}
local event_timer = "AppleTV_auto_room_off_events"
local event_queue = {}
local delivering = false
local modes = feedback.display_states

local function delay()
  local mode = Properties and Properties["Auto Room Off"]
  local state = modes[observed]
  if state ~= "Asleep" and state ~= "Screensaver" then return end
  if not (Companion.session_connected and observed == Companion.attention_state) then return end
  if mode ~= state and mode ~= "Screensaver or Asleep" then return end
  if state == "Screensaver" and Companion.proxy_play_state == "PLAY" then return end
  local minutes = tonumber(Properties[state .. " Room Off Delay"])
  if state == "Asleep" then return math.max(0, math.min(60, minutes or 1)) end
  return math.max(1, math.min(180, minutes or 15))
end

local function watching(source)
  source = tonumber(source)
  return source and source > 0 and (feedback.MSP.is_own_device(source) or Mini.is_native_handoff_source(source))
end

local function publish_room_event(room, event)
  Driver.set_variable("AUTO_ROOM_OFF_ROOM_ID", room)
  feedback.fire_event("Auto Room Off " .. event)
end

local function deliver_event(room, event)
  delivering = true
  publish_room_event(room, event)
  local function next_event()
    delivering = false
    local next_item = table.remove(event_queue, 1)
    while next_item do
      next_item()
      if delivering then return end
      next_item = table.remove(event_queue, 1)
    end
  end
  if not SetTimer(event_timer, 500, next_event) then
    Log.error("Could not schedule Auto Room Off event delivery")
    next_event()
  end
end

local function announce(room, event)
  local pending = false
  for _, entry in pairs(rooms) do
    if entry.timer then pending = true break end
  end
  Driver.set_variable("AUTO_ROOM_OFF_PENDING", pending)
  if delivering then
    event_queue[#event_queue + 1] = function() deliver_event(room, event) end
  elseif event == "Triggered" and Properties["Auto Room Off Action"] == "Event Only" then
    deliver_event(room, event)
  else
    publish_room_event(room, event)
  end
end

local function finish(entry, event)
  Driver.cancel_timer(entry.timer)
  entry.timer, entry.remaining = nil, nil
  announce(entry.room, event)
end

local function remove(room)
  local entry = rooms[room]
  rooms[room] = nil
  if entry and entry.timer then finish(entry, "Countdown Cancelled") end
end

local function expire(room, entry)
  if rooms[room] ~= entry or not entry.timer then return end
  local ok, live = pcall(C4.GetDeviceVariable, C4, room, 1000)
  if not ok or tonumber(live) ~= entry.source or not delay() or not watching(live) then
    finish(entry, "Countdown Cancelled")
    return
  end
  local action = Properties["Auto Room Off Action"] or "Room Off"
  if action == "Event Only" and delivering then
    event_queue[#event_queue + 1] = function() expire(room, entry) end
    return
  end
  Log.debug("Auto Room Off: room " .. room .. " (" .. modes[observed] .. "), " .. action)
  entry.timer = nil
  if action == "Room Off" then
    local sent, err = pcall(C4.SendToDevice, C4, room, "ROOM_OFF", {})
    if not sent then
      Log.error("Room Off failed for room " .. room .. ": " .. tostring(err))
      announce(room, "Countdown Cancelled")
      return
    end
  end
  announce(room, "Triggered")
end

function Auto.source_changed(room, source, display_changed)
  room, source = tonumber(room), tonumber(source)
  if not room or room <= 0 then return end
  local previous = rooms[room]
  local resuming = previous and previous.source == source
  if resuming then
    if not previous.remaining or suspended then return end
  else
    remove(room)
  end
  local minutes = delay()
  if not minutes or not watching(source) then
    if resuming then remove(room) end
    return
  end
  if minutes == 0 and not display_changed then return end
  local entry = { room = room, source = source, timer = "AppleTV_auto_room_off_" .. room }
  rooms[room] = entry
  if minutes == 0 then
    expire(room, entry)
  else
    local remaining = resuming and previous.remaining or minutes * 60000
    entry.deadline = shared.clock_ms() + remaining
    local timer = SetTimer(entry.timer, remaining, function() expire(room, entry) end)
    if not timer then
      if resuming then finish(entry, "Countdown Cancelled") end
      rooms[room] = nil
      Log.error("Could not start Auto Room Off timer for room " .. room)
      return
    end
    if not resuming then announce(room, "Countdown Started") end
  end
end

function Auto.refresh(display_changed)
  local sources = Mini.room_sources
  for room in pairs(rooms) do
    if not (sources[room] or sources[tostring(room)]) then remove(room) end
  end
  for room, source in pairs(sources) do Auto.source_changed(room, source, display_changed) end
end

local function clear_rooms()
  for room in pairs(rooms) do remove(room) end
end

function Auto.reset()
  observed, suspended = nil, nil
  clear_rooms()
  Driver.cancel_timer(event_timer)
  event_queue, delivering = {}, false
end

function Auto.suspend()
  if not observed then return end
  suspended, observed = observed, nil
  for room, entry in pairs(rooms) do
    if entry.timer and entry.deadline then
      Driver.cancel_timer(entry.timer)
      rooms[room] = {
        room = room, source = entry.source, timer = entry.timer,
        remaining = math.max(1, entry.deadline - shared.clock_ms()),
      }
    end
  end
end

function Auto.playback_changed()
  if modes[observed or suspended] ~= "Screensaver" then return end
  if Companion.proxy_play_state == "PLAY" then
    clear_rooms()
  else
    Auto.refresh()
  end
end

function Auto.report(state)
  if not Companion.session_connected or observed == state then return end
  local transition = modes[observed] ~= nil
  if suspended ~= state then clear_rooms() end
  observed, suspended = state, nil
  if delay() then Auto.refresh(transition) end
end

local function settings_changed()
  clear_rooms()
  Auto.refresh()
end
OPC.Auto_Room_Off = settings_changed
OPC.Auto_Room_Off_Action = settings_changed
OPC.Screensaver_Room_Off_Delay = settings_changed
OPC.Asleep_Room_Off_Delay = settings_changed
OPC.After_Mini_App_Launch = settings_changed
OPC.Native_Apple_TV_Driver = settings_changed

EC.CANCEL_AUTO_ROOM_OFF = function()
  for _, entry in pairs(rooms) do
    if entry.timer then finish(entry, "Countdown Cancelled") end
  end
end
EC.Cancel_Auto_Room_Off = EC.CANCEL_AUTO_ROOM_OFF
return Auto
