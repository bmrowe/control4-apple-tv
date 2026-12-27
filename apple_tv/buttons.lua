-- Remote buttons, holds and the Menu tap on select.

local shared = require("apple_tv.shared")
local C4Driver, has_c4, Log = shared.C4Driver, shared.has_c4, shared.Log
local Companion = require("apple_tv.companion").Companion
local fire_event = require("apple_tv.now_playing").fire_event

C4Driver.menu_tap_property = "Send Menu Tap on ON"

function C4Driver.menu_tap_on_select_enabled()
  local configured = Properties and Properties[C4Driver.menu_tap_property]
  return tostring(configured or "False") == "True"
end

-- Off by default: on an awake Apple TV the tap is a real navigation event.
function C4Driver.request_menu_tap_on_select()
  if not C4Driver.menu_tap_on_select_enabled() then return false end
  local now = C4Driver.now_ms()
  local last = Companion.menu_tap_last_at_ms
  if last and (now - last) >= 0 and (now - last) < (Companion.menu_tap_debounce_ms or 0) then
    Log.debug("Menu tap on select suppressed: duplicate ON")
    return false
  end
  Companion.menu_tap_last_at_ms = now
  Companion.menu_tap_on_select_pending = true
  C4Driver.arm_menu_tap_on_select()
  return true
end

-- Held so a launch can cancel it: ON arrives ~9ms before the SET_INPUT that
-- carries the launch, and an immediate tap backs out of the opening app.
function C4Driver.arm_menu_tap_on_select()
  if not (has_c4() and type(SetTimer) == "function") then
    return C4Driver.flush_menu_tap_on_select()
  end
  C4Driver.cancel_timer(Companion.menu_tap_timer)
  local ok, err = pcall(SetTimer, Companion.menu_tap_timer, Companion.menu_tap_grace_ms, function()
    C4Driver.flush_menu_tap_on_select()
  end)
  if not ok then
    Log.debug("Menu tap grace timer unavailable: " .. tostring(err))
    return C4Driver.flush_menu_tap_on_select()
  end
  return false
end

function C4Driver.flush_menu_tap_on_select()
  if not Companion.menu_tap_on_select_pending then return false end
  local client = Companion.client
  if not (client and client.is_ready_for_commands and client:is_ready_for_commands()) then
    return false
  end
  Companion.menu_tap_on_select_pending = false
  C4Driver.cancel_timer(Companion.menu_tap_timer)
  Log.debug("sending Menu tap on device select")
  Companion.button_action("MENU", nil, { priority = true })
  return true
end

function C4Driver.cancel_menu_tap_on_select(reason)
  C4Driver.cancel_timer(Companion.menu_tap_timer)
  if not Companion.menu_tap_on_select_pending then return false end
  Companion.menu_tap_on_select_pending = false
  Log.debug("pending Menu tap on select dropped: " .. tostring(reason or "deselected"))
  return true
end

function C4Driver.button_hold(name, duration_ms)
  local down = Companion.button(name, 1)
  if not (has_c4() and type(SetTimer) == "function") then
    return { down, Companion.button(name, 2) }
  end
  C4Driver.cancel_timer(Companion.hold_timer)
  local ok, err = pcall(SetTimer, Companion.hold_timer, duration_ms or Companion.hold_ms, function()
    Companion.button(name, 2)
  end)
  if not ok then
    Log.debug("HID hold timer unavailable: " .. tostring(err))
    return { down, Companion.button(name, 2) }
  end
  return { down }
end

local DOWN_ACTIONS = { down = true, press = true, start = true }
local UP_ACTIONS = { up = true, release = true, stop = true }

function C4Driver.max_hold_ms()
  local seconds = tonumber(Properties and Properties["Max Hold Time"]) or 10
  return math.max(1, math.min(60, seconds)) * 1000
end

function C4Driver.release_held_button(reason)
  local held = Companion.held_button
  if not held then return nil end
  Companion.held_button = nil
  C4Driver.cancel_timer(Companion.hold_release_timer)
  Log.debug("HID release " .. held .. ": " .. reason)
  return Companion.button(held, 2)
end

-- A lost release would leave tvOS holding the button (scrubbing, menus), so
-- one held button at a time and a Max Hold Time safety release.
function C4Driver.remote_button_action(hid, action, options)
  local verb = string.lower(tostring(action or ""))
  if DOWN_ACTIONS[verb] then
    if Companion.held_button == hid then return nil end
    C4Driver.release_held_button("another button pressed")
    Companion.held_button = hid
    if has_c4() and type(SetTimer) == "function" then
      pcall(SetTimer, Companion.hold_release_timer, C4Driver.max_hold_ms(), function()
        if C4Driver.release_held_button("no release within Max Hold Time") then
          fire_event("Hold Timed Out")
        end
      end)
    end
    return { Companion.button(hid, 1, options) }
  end
  if UP_ACTIONS[verb] then
    if Companion.held_button ~= hid then
      Log.debug("HID release " .. hid .. " ignored: not held")
      return nil
    end
    return { C4Driver.release_held_button("released") }
  end
  if verb == "hold" or verb == "longpress" or verb == "long_press" then
    return C4Driver.button_hold(hid)
  end
  return Companion.button_action(hid, action, options)
end

-- Skip, rewind and fast forward use the app's own controls when it has them, and
-- press or hold the arrows when it doesn't.
local TRANSPORT = {
  SKIP_FWD = { arrow = "RIGHT", skip = "SKIP_FORWARD", sign = 1 },
  SKIP_REV = { arrow = "LEFT", skip = "SKIP_BACKWARD", sign = -1 },
  SCAN_FWD = { arrow = "RIGHT", skip = "SKIP_FORWARD", sign = 1, seek = "FAST_FORWARD" },
  SCAN_REV = { arrow = "LEFT", skip = "SKIP_BACKWARD", sign = -1, seek = "REWIND" },
}
local SEEK_TAP_MS = 400

function C4Driver.skip_seconds()
  return tonumber(Properties and Properties["Skip Time"]) or 15
end

local function skip(button)
  local seconds = C4Driver.skip_seconds()
  if seconds <= 0 or not Companion.supports_media(button.skip) then return nil end
  C4Driver.release_held_button("another button pressed")
  return { Companion.skip(button.sign * seconds) }
end

function C4Driver.transport_button(command, action)
  local button = TRANSPORT[command]
  if not button then return nil, false end
  local verb = string.lower(tostring(action or ""))
  local held = Companion.held_button
  if UP_ACTIONS[verb] then
    if button.seek and held == button.seek then
      local released = C4Driver.remote_button_action(button.seek, action)
      if C4Driver.now_ms() - (Companion.seek_started_at_ms or 0) < SEEK_TAP_MS then skip(button) end
      return released, true
    end
    if held == button.arrow then return C4Driver.remote_button_action(button.arrow, action), true end
    return nil, true
  end
  if DOWN_ACTIONS[verb] and button.seek then
    if held == button.seek or not Companion.supports_media(button.seek) then
      return C4Driver.remote_button_action(held == button.seek and button.seek or button.arrow, action), true
    end
    Companion.seek_started_at_ms = C4Driver.now_ms()
    return C4Driver.remote_button_action(button.seek, action), true
  end
  return skip(button) or C4Driver.remote_button_action(button.arrow, action), true
end

function C4Driver.send_remote_button(hid, action, hold)
  C4Driver.ensure_companion_client_if_paired()
  C4Driver.ensure_airplay_monitor_for_room("device specific command")
  if hold then
    return C4Driver.button_hold(hid)
  end
  return Companion.button_action(hid, action)
end

-- Device Specific Commands, for buttons Control4 never routes as proxy commands
-- (CONTROL4) and for programming that has no remote behind it.
C4Driver.remote_buttons = {
  ["Home"] = { "HOME" },
  ["Menu"] = { "MENU" },
  ["Guide"] = { "GUIDE" },
  ["Select"] = { "SELECT" },
  ["Play/Pause"] = { "PLAY_PAUSE" },
  ["Next Track"] = { "NEXT_TRACK" },
  ["Previous Track"] = { "PREVIOUS_TRACK" },
  ["Channel Up"] = { "CHANNEL_UP" },
  ["Channel Down"] = { "CHANNEL_DOWN" },
  ["Volume Up"] = { "VOLUME_UP" },
  ["Volume Down"] = { "VOLUME_DOWN" },
  ["Page Up"] = { "PAGE_UP" },
  ["Page Down"] = { "PAGE_DOWN" },
  ["Control Center"] = { "HOME", hold = true },
  ["App Switcher"] = { "HOME", action = "double" },
  ["Sleep"] = { "SLEEP" },
  ["Wake"] = { "WAKE" },
}
