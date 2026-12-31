local shared = require("apple_tv.shared")
local Driver, Log = shared.C4Driver, shared.Log
local Companion = require("apple_tv.companion").Companion
local Mini = require("apple_tv.mini_apps").C4MiniApps
local feedback = require("apple_tv.now_playing")

local Auto = {}
Driver.auto_room_off = Auto

-- Only trust a display report received during the current session.
local observed, rooms = nil, {}
local modes = feedback.display_states

local function delay()
  local mode = Properties and Properties["Auto Room Off"]
  local state = modes[observed]
  if state ~= "Asleep" and state ~= "Screensaver" then return end
  if not (Companion.session_connected and observed == Companion.attention_state) then return end
  if mode ~= state and mode ~= "Screensaver or Asleep" then return end
  local minutes = tonumber(Properties[state .. " Room Off Delay"])
  if state == "Asleep" then return math.max(0, math.min(60, minutes or 0)) end
  return math.max(1, math.min(180, minutes or 15))
end

local function watching(source, scan)
  source = tonumber(source)
  if not source or source <= 0 then return false end
  if feedback.MSP.is_own_device(source) then return true end
  scan = scan or {}
  if not scan.sources then scan.sources = Mini.handoff_sources() end
  return scan.sources[source] == true
end

local function announce(room, event)
  local pending = false
  for _, entry in pairs(rooms) do
    if entry.timer then pending = true break end
  end
  Driver.set_variable("AUTO_ROOM_OFF_PENDING", pending)
  Driver.set_variable("AUTO_ROOM_OFF_ROOM_ID", room)
  feedback.fire_event("Auto Room Off " .. event)
end

-- Keep completed entries until the room leaves or the display changes.
-- Duplicate source notifications must not restart a cancelled countdown.
local function finish(entry, event)
  Driver.cancel_timer(entry.timer)
  entry.timer = nil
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

function Auto.source_changed(room, source, display_changed, scan)
  room, source = tonumber(room), tonumber(source)
  if not room or room <= 0 then return end
  local entry = rooms[room]
  if entry and entry.source == source then return end
  remove(room)
  local minutes = delay()
  if not minutes or not watching(source, scan) then return end
  -- Selecting a sleeping Apple TV may itself be waking it up.
  if minutes == 0 and not display_changed then return end
  entry = { room = room, source = source, timer = "AppleTV_auto_room_off_" .. room }
  rooms[room] = entry
  if minutes == 0 then
    expire(room, entry)
  else
    local timer = SetTimer(entry.timer, minutes * 60000, function() expire(room, entry) end)
    if not timer then
      rooms[room] = nil
      Log.error("Could not start Auto Room Off timer for room " .. room)
      return
    end
    announce(room, "Countdown Started")
  end
end

function Auto.refresh(display_changed)
  local sources = Mini.room_sources
  for room in pairs(rooms) do
    if not (sources[room] or sources[tostring(room)]) then remove(room) end
  end
  local scan = {}
  for room, source in pairs(sources) do Auto.source_changed(room, source, display_changed, scan) end
end

function Auto.reset()
  observed = nil
  for room in pairs(rooms) do remove(room) end
end

function Auto.report(state)
  if not Companion.session_connected or observed == state then return end
  -- A startup snapshot can arrive while selection is waking the Apple TV.
  local transition = modes[observed] ~= nil
  Auto.reset()
  observed = state
  if delay() then Auto.refresh(transition) end
end

local function settings_changed()
  for room in pairs(rooms) do remove(room) end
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
