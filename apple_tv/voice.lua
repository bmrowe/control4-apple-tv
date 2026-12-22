-- Halo push-to-talk through AppleBridge.

local shared = require("apple_tv.shared")
local C4Driver, has_c4, Log = shared.C4Driver, shared.has_c4, shared.Log
local send_to_player_proxy = require("apple_tv.now_playing").send_to_player_proxy

-- Halo push-to-talk. AppleBridge creates the appled HAP remote, and Voice
-- Coordinator the appletv voice target, only for appleTV.c4z devices that
-- declare push-to-talk. The voice build is that file; this one never is.
local Voice = {
  selector_property = "Apple TV Selector",
  status_property = "Voice Status",
  status_variable = "AppleTV Status",
  not_activated = "Not Activated [0]",
  ptt_url = "",
  available = {},
}

function Voice.enabled()
  if not (has_c4() and C4.GetCapability) then return false end
  local ok, value = pcall(C4.GetCapability, C4, "push-to-talk")
  return ok and string.upper(tostring(value or "")) == "TRUE"
end

function Voice.bridge_id()
  if not (has_c4() and C4.GetDevicesByC4iName) then return nil end
  local ok, devices = pcall(C4.GetDevicesByC4iName, C4, "AppleBridge.c4z")
  return ok and type(devices) == "table" and tonumber((next(devices))) or nil
end

-- PersistData is shared with the native driver this build replaces, so its
-- CurAppleTV selection carries over.
function Voice.saved_selection()
  return type(PersistData) == "table" and PersistData.CurAppleTV or nil
end

function Voice.activate(selection)
  if not Voice.enabled() or not selection or selection == "" then return end
  if type(PersistData) == "table" then PersistData.CurAppleTV = selection end
  local bridge = Voice.bridge_id()
  if not bridge then
    C4Driver.update_property(Voice.status_property, "AppleBridge is not in the project")
    return
  end
  Log.debug("voice: activating " .. selection .. " through AppleBridge " .. bridge)
  C4:SendToDevice(bridge, "ACTIVATE", { REMOTE = selection, ID = C4:GetDeviceID() })
end

-- Voice Coordinator 141+ lists an Apple TV as a target only once its
-- "AppleTV Status" variable, which the native driver keeps, says activated.
function Voice.activation_status()
  return Voice.ptt_url ~= "" and "Remote Activated: IP Control Enabled" or "Not Activated: No IR Configured"
end

function Voice.set_ptt_url(url)
  Voice.ptt_url = url or ""
  if type(PersistData) == "table" then PersistData.PTT_URL = Voice.ptt_url end
  send_to_player_proxy("SET_PTT_URL", { URL = Voice.ptt_url, Protocol = "Control4" })
  C4Driver.update_property(Voice.status_property, Voice.ptt_url ~= "" and "Active" or "Not Active")
  if Voice.status_added and C4.SetVariable then
    pcall(C4.SetVariable, C4, Voice.status_variable, Voice.activation_status())
  end
end

function Voice.init()
  if not Voice.enabled() then return end
  if C4.AddVariable then
    pcall(C4.AddVariable, C4, Voice.status_variable, Voice.activation_status(), "STRING", true, false)
    Voice.status_added = true
  end
  -- AppleBridge only resends ACTIVE on its next status, so restore the URL
  -- a driver update would otherwise lose.
  local saved_url = type(PersistData) == "table" and PersistData.PTT_URL or ""
  if saved_url ~= "" then Voice.set_ptt_url(saved_url) end
  Voice.activate((Properties and Properties[Voice.selector_property] ~= "" and
    Properties[Voice.selector_property]) or Voice.saved_selection())
end

function Voice.on_active(params)
  Voice.set_ptt_url(params.URL)
  local name = Voice.available[tostring(params.ID or "")]
  if name then
    C4Driver.update_property(Voice.selector_property, name .. " [" .. tostring(params.ID) .. "]")
  end
end

-- params maps HomeKit remote identifiers to Apple TV names.
function Voice.on_available_changed(params)
  Voice.available = {}
  local items = {}
  for id, name in pairs(params or {}) do
    Voice.available[tostring(id)] = tostring(name)
    items[#items + 1] = tostring(name) .. " [" .. tostring(id) .. "]"
  end
  table.sort(items)
  table.insert(items, 1, Voice.not_activated)
  C4Driver.update_property_list(Voice.selector_property, items)
  local saved = Voice.saved_selection()
  for _, item in ipairs(items) do
    if saved and item == saved then
      C4Driver.update_property(Voice.selector_property, saved)
      Voice.activate(saved)
    end
  end
end

function Voice.target_config()
  return Voice.enabled() and Voice.ptt_url or ""
end

C4Driver.Voice = Voice

return {
  Voice = Voice,
}
