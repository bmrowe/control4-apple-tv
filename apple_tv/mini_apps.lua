-- Mini App inputs, launches and room selection.

local shared = require("apple_tv.shared")
local C4Driver, has_c4, clock_ms, Log = shared.C4Driver, shared.has_c4, shared.clock_ms, shared.Log
local Companion = require("apple_tv.companion").Companion

local C4MiniApps = {
  PASSTHROUGH_PROXY = 5001,
  SWITCHER_PROXY = 5002,
  USES_DEDICATED_SWITCHER = true,
  MINIAPP_BINDING_START = 3101,
  MINIAPP_BINDING_END = 3125,
  MINIAPP_TYPE = "UM_APPLETV",
  aliases = {
    ["abC iView"] = "au.net.abc.ABCiView",
    ["amazon prime video"] = "com.amazon.aiv.AIVApp",
    ["apple tv"] = "com.apple.TVWatchList",
    ["apple tv+"] = "com.apple.TVWatchList",
    ["directv"] = "com.att.tv",
    ["disney plus"] = "com.disney.disneyplus",
    ["disney+"] = "com.disney.disneyplus",
    ["hbo max"] = "com.wbd.stream",
    ["hulu"] = "com.hulu.plus",
    ["max"] = "com.wbd.stream",
    ["pandora"] = "com.pandora",
    ["peacock"] = "com.peacocktv.peacock",
    ["peacock tv"] = "com.peacocktv.peacock",
    ["prime video"] = "com.amazon.aiv.AIVApp",
    ["tenplay"] = "com.networkten.epg",
    ["youtube"] = "com.google.ios.youtube",
  },
  bindings = {},
  pending_retry = nil,
  launch_debounce_ms = 1000,
  native_handoff_timer = "AppleTV_native_driver_handoff",
  native_handoff_delay_ms = 750,
  handoff_verify_delay_ms = 1000,
  active_handoff_timers = {},
  after_launch_property = "After Mini App Launch",
  native_driver_property = "Native Apple TV Driver",
  after_launch_return = "Return To This Driver",
  after_launch_native = "Select Native Apple TV Driver",
  native_driver_not_selected = "Not Selected",
  last_launch_id = nil,
  last_launch_at_ms = nil,
  power_off_debounce_ms = 1000,
  last_power_off_hid = nil,
  last_power_off_at_ms = nil,
  button_defaults = {
    MENU = "Home",
    GUIDE = "Menu",
    INFO = "Home",
    CANCEL = "Menu",
    RECALL = "Back",
    RECORD = "Do Nothing",
    PVR = "Do Nothing",
    OFF = "Do Nothing",
    RED = "Do Nothing",
    GREEN = "Do Nothing",
    YELLOW = "Do Nothing",
    BLUE = "Do Nothing",
    CUSTOM_1 = "Do Nothing",
    CUSTOM_2 = "Do Nothing",
    CUSTOM_3 = "Do Nothing",
  },
  button_properties = {
    OFF = "On Power Off",
    RECALL = "PREV Button",
    PVR = "DVR Button",
    RED = "Red Button",
    GREEN = "Green Button",
    YELLOW = "Yellow Button",
    BLUE = "Blue Button",
    CUSTOM_1 = "Custom Button 1",
    CUSTOM_2 = "Custom Button 2",
    CUSTOM_3 = "Custom Button 3",
  },
  room_ids = {},
  room_sources = {},
}

function C4MiniApps.is_binding(binding_id)
  return binding_id >= C4MiniApps.MINIAPP_BINDING_START and binding_id <= C4MiniApps.MINIAPP_BINDING_END
end

function C4MiniApps.resolve(binding_id, params)
  local bound = C4MiniApps.bindings[binding_id]
  if bound then
    return bound
  end

  if params then
    local service_id = params.SERVICE_ID or params.service_id or params.APP_ID or params.app_id
    local name = params.APP_NAME or params.app_name or params.NAME or params.name
    if service_id or name then
      return {
        service_id = service_id,
        name = name,
      }
    end
  end

  return nil
end

function C4MiniApps.alias_for(name)
  local normalized = Companion.normalize_app_name(name)
  if normalized == "" then return nil end
  for alias, bundle_id in pairs(C4MiniApps.aliases or {}) do
    if Companion.normalize_app_name(alias) == normalized then
      return bundle_id, alias
    end
  end
  if #normalized >= 4 then
    local best_match, best_alias, best_score, tied
    for alias, bundle_id in pairs(C4MiniApps.aliases or {}) do
      local score = Companion.fuzzy_match_score(normalized, Companion.normalize_app_name(alias))
      if score then
        if not best_score or score > best_score then
          best_match, best_alias, best_score, tied = bundle_id, alias, score, false
        elseif score == best_score and bundle_id ~= best_match then
          tied = true
        end
      end
    end
    if tied then
      return nil, nil, "multiple aliases match " .. tostring(name)
    end
    return best_match, best_alias
  end
  return nil
end

function C4MiniApps.exact_alias_for(name)
  local normalized = Companion.normalize_app_name(name)
  if normalized == "" then return nil end
  for alias, bundle_id in pairs(C4MiniApps.aliases or {}) do
    if Companion.normalize_app_name(alias) == normalized then
      return bundle_id, alias
    end
  end
  return nil
end

function C4MiniApps.resolve_launch_id(service)
  service = service or {}
  local service_id = service.service_id
  local name = service.name

  if Companion.looks_like_launch_identifier(service_id) then
    Log.debug("mini app provided launch id " .. tostring(service_id))
    return service_id
  end
  if Companion.looks_like_launch_identifier(name) then
    Log.debug("mini app provided launch id in name " .. tostring(name))
    return name
  end

  if service_id and service_id ~= "" and (not name or name == "") then
    name = service_id
    Log.debug("mini app service id appears to be app name: " .. tostring(service_id))
  end

  local bundle_candidates, name_candidates = C4MiniApps.split_service_ids(service.service_ids)
  local preferred_bundle_id = C4MiniApps.exact_alias_for(name)

  for _, candidate in ipairs(bundle_candidates) do
    local bundle_id = Companion.find_app_by_bundle_id(candidate)
    if bundle_id then
      Log.debug("mini app resolved from platform bundle id: " .. tostring(candidate) ..
        " -> " .. tostring(bundle_id))
      return bundle_id
    end
  end

  local exact_candidates = {}
  if name and name ~= "" then
    exact_candidates[1] = name
  end
  for _, candidate in ipairs(name_candidates) do
    exact_candidates[#exact_candidates + 1] = candidate
  end
  for _, candidate in ipairs(exact_candidates) do
    local exact_id = Companion.find_app_by_exact_name(candidate,
      candidate == name and preferred_bundle_id or nil)
    if exact_id then
      Log.debug("mini app resolved from app list: " .. tostring(candidate) ..
        " -> " .. tostring(exact_id))
      return exact_id
    end
  end

  local dynamic_id = Companion.find_app_by_name(name, preferred_bundle_id)
  if dynamic_id then
    Log.debug("mini app resolved from app list: " .. tostring(name) .. " -> " .. tostring(dynamic_id))
    return dynamic_id
  end

  for _, candidate in ipairs(name_candidates) do
    local platform_id = Companion.find_app_by_name(candidate)
    if platform_id then
      Log.debug("mini app resolved from platform name: " .. tostring(candidate) ..
        " -> " .. tostring(platform_id))
      return platform_id
    end
  end

  local alias_id, alias_name, alias_err = C4MiniApps.alias_for(name)
  if alias_id then
    Log.debug("mini app resolved from alias: " .. tostring(name) ..
      " -> " .. tostring(alias_name) .. " -> " .. tostring(alias_id))
    return alias_id
  end
  if alias_err then
    Log.error("mini app alias match failed: " .. tostring(alias_err))
  end

  return nil
end

function C4MiniApps.queue_retry(service, app_proxy_id)
  if not service or service._retried then
    return false
  end
  C4MiniApps.pending_retry = {
    service = {
      service_id = service.service_id,
      name = service.name,
      _retried = true,
    },
    app_proxy_id = app_proxy_id,
  }
  Log.debug("mini app unresolved; refreshing app list before retry: " ..
    tostring(service.name or service.service_id or "unknown"))
  if C4Driver and C4Driver.refresh_app_list then
    C4Driver.refresh_app_list()
    return true
  end
  return false
end

function C4MiniApps.now_ms()
  if C4Driver and C4Driver.now_ms then
    return C4Driver.now_ms()
  end
  return clock_ms()
end

function C4MiniApps.is_duplicate_launch(launch_id)
  local now = C4MiniApps.now_ms()
  local last_at = C4MiniApps.last_launch_at_ms
  if C4MiniApps.last_launch_id == launch_id and last_at and
     (now - last_at) >= 0 and (now - last_at) < C4MiniApps.launch_debounce_ms
  then
    Log.debug("mini app duplicate launch suppressed " .. tostring(launch_id))
    return true
  end
  C4MiniApps.last_launch_id = launch_id
  C4MiniApps.last_launch_at_ms = now
  return false
end

function C4MiniApps.is_duplicate_power_off_action(hid)
  local now = C4MiniApps.now_ms()
  local last_at = C4MiniApps.last_power_off_at_ms
  if C4MiniApps.last_power_off_hid == hid and last_at and
     (now - last_at) >= 0 and (now - last_at) < C4MiniApps.power_off_debounce_ms
  then
    Log.debug("power-off duplicate action suppressed: " .. tostring(hid))
    return true
  end
  C4MiniApps.last_power_off_hid = hid
  C4MiniApps.last_power_off_at_ms = now
  return false
end

function C4MiniApps.native_driver_row(device_id, name)
  return tostring(name or ("Device " .. tostring(device_id))) .. " [" .. tostring(device_id) .. "]"
end

function C4MiniApps.parse_native_driver_selection(value)
  local text = tostring(value or "")
  if text == "" or text == C4MiniApps.native_driver_not_selected then
    return nil
  end
  local bracketed = text:match("%[(%d+)%]%s*$")
  return tonumber(bracketed or text)
end

function C4MiniApps.device_info_value(info, ...)
  if type(info) ~= "table" then
    return nil
  end
  for i = 1, select("#", ...) do
    local key = select(i, ...)
    local value = info[key]
    if value ~= nil and tostring(value) ~= "" then
      return value
    end
  end
  return nil
end

function C4MiniApps.same_device_id(left, right)
  local left_num = tonumber(left)
  local right_num = tonumber(right)
  if left_num and right_num then
    return left_num == right_num
  end
  return tostring(left) == tostring(right)
end

function C4MiniApps.device_display_name(device_id, info, fallback)
  local name = C4MiniApps.device_info_value(info, "name", "deviceName", "displayName", "device_display_name")
  if name then
    return tostring(name)
  end
  if has_c4() and C4.GetDeviceDisplayName then
    local ok, value = pcall(function() return C4:GetDeviceDisplayName(device_id) end)
    if ok and value and tostring(value) ~= "" then
      return tostring(value)
    end
  end
  return tostring(fallback or ("Device " .. tostring(device_id)))
end

function C4MiniApps.device_driver_filename(info)
  return tostring(C4MiniApps.device_info_value(info,
    "driverFileName", "driver_filename", "driverFilename", "filename", "fileName", "c4i", "driver") or "")
end

function C4MiniApps.normalized_driver_filename(filename)
  local text = tostring(filename or ""):gsub("\\", "/")
  local basename = text:match("([^/]+)$") or text
  return basename:lower()
end

function C4MiniApps.is_native_apple_tv_candidate(device_id, info, name)
  local own_id = has_c4() and C4.GetDeviceID and tonumber(C4:GetDeviceID()) or nil
  if own_id and tonumber(device_id) == own_id then
    return false
  end

  local driver_file = C4MiniApps.device_driver_filename(info)
  local driver_lower = C4MiniApps.normalized_driver_filename(driver_file)
  if driver_lower == "" then
    if tostring(name or ""):lower():find("apple", 1, true) then
      Log.debug("native Apple TV candidate skipped: no driver filename id=" ..
        tostring(device_id) .. " name=" .. tostring(name))
    end
    return false
  end
  if driver_lower:find("control4_apple_tv", 1, true) or driver_lower:find("app switcher", 1, true) then
    return false
  end
  return driver_lower == "appletv.c4z"
end

function C4MiniApps.refresh_native_apple_tv_drivers()
  local items = { C4MiniApps.native_driver_not_selected }
  if not (has_c4() and C4.GetDevices) then
    C4Driver.update_property_list(C4MiniApps.native_driver_property, items)
    Log.debug("native Apple TV driver list refresh skipped: C4.GetDevices unavailable")
    return items
  end

  local ok, devices = pcall(function() return C4:GetDevices({}) end)
  if not ok or type(devices) ~= "table" then
    C4Driver.update_property_list(C4MiniApps.native_driver_property, items)
    Log.error("native Apple TV driver list refresh failed: " .. tostring(devices))
    return items
  end

  local rows = {}
  for key, info in pairs(devices) do
    local device_id = tonumber(C4MiniApps.device_info_value(info, "id", "deviceId", "idDevice") or key)
    if device_id then
      local name = C4MiniApps.device_display_name(device_id, info, info)
      if C4MiniApps.is_native_apple_tv_candidate(device_id, info, name) then
        rows[#rows + 1] = {
          id = device_id,
          name = name,
          driver_file = C4MiniApps.device_driver_filename(info),
        }
      end
    end
  end

  table.sort(rows, function(a, b)
    return tostring(a.name):lower() < tostring(b.name):lower()
  end)

  for _, row in ipairs(rows) do
    items[#items + 1] = C4MiniApps.native_driver_row(row.id, row.name)
    Log.debug("native Apple TV driver candidate: id=" .. tostring(row.id) ..
      " name=" .. tostring(row.name) ..
      " driver=" .. tostring(row.driver_file))
  end

  C4Driver.update_property_list(C4MiniApps.native_driver_property, items)
  local selected = Properties and Properties[C4MiniApps.native_driver_property] or ""
  local selected_ok = selected == "" or selected == C4MiniApps.native_driver_not_selected
  for _, item in ipairs(items) do
    if selected == item then
      selected_ok = true
      break
    end
  end
  if not selected_ok then
    C4Driver.update_property(C4MiniApps.native_driver_property, C4MiniApps.native_driver_not_selected)
    Log.debug("native Apple TV driver selection reset; previous value no longer valid: " .. tostring(selected))
  end
  Log.debug("native Apple TV driver list refreshed: count=" .. tostring(#items - 1))
  return items
end

function C4MiniApps.select_native_apple_tv_after_launch(app_proxy_id)
  if not (has_c4() and C4.SendToDevice) then
    return false
  end
  if not app_proxy_id then
    Log.debug("mini app native handoff skipped: no app proxy id")
    return false
  end

  local selected = Properties and Properties[C4MiniApps.native_driver_property] or ""
  local native_device_id = C4MiniApps.parse_native_driver_selection(selected)
  if not native_device_id then
    Log.debug("mini app native handoff skipped: no native Apple TV driver selected")
    return false
  end
  local proxy_device_id = C4MiniApps.resolve_selectable_device_id(native_device_id)
  local passthrough_proxy_device_id = C4MiniApps.resolve_own_passthrough_device_id()
  -- Scoped by app proxy rather than room: the rooms are not known yet, and two
  -- Mini App launches in flight at once arrive on different app proxies.
  local timer_name = C4MiniApps.native_handoff_timer .. "_" .. tostring(app_proxy_id)

  -- Usually empty: CURRENT_SELECTED_DEVICE lags this dispatch by ~50ms, so the
  -- real matching happens when the timer fires. This only carries the tolerance
  -- for a room that moves to our own passthrough proxy meanwhile.
  local rooms_at_launch = {}
  for room_id, device_id in pairs(C4MiniApps.room_sources or {}) do
    if C4MiniApps.same_device_id(device_id, app_proxy_id) then
      rooms_at_launch[room_id] = true
    end
  end

  local function reselect()
    C4MiniApps.active_handoff_timers[timer_name] = nil

    local target_rooms = {}
    for room_id, device_id in pairs(C4MiniApps.room_sources or {}) do
      if C4MiniApps.same_device_id(device_id, app_proxy_id) then
        target_rooms[#target_rooms + 1] = room_id
      elseif rooms_at_launch[room_id] and passthrough_proxy_device_id and
             C4MiniApps.same_device_id(device_id, passthrough_proxy_device_id)
      then
        target_rooms[#target_rooms + 1] = room_id
      end
    end
    if #target_rooms == 0 then
      Log.debug("mini app native handoff skipped: no room selected on app proxy " ..
        tostring(app_proxy_id))
      return false
    end

    -- The room reports the media proxy as its selected device; the driver id is
    -- the fallback for installs where the proxy lookup found nothing.
    local target_device_id = proxy_device_id or native_device_id
    for _, room_id in ipairs(target_rooms) do
      Log.debug("mini app native handoff selecting device " .. tostring(target_device_id) ..
        " in room " .. tostring(room_id) ..
        " nativeDriver=" .. tostring(native_device_id))
      C4:SendToDevice(room_id, "SELECT_VIDEO_DEVICE", {
        deviceid = target_device_id,
        DEVICE_ID = target_device_id,
      })
      C4MiniApps.verify_native_handoff(room_id, native_device_id, proxy_device_id)
    end
    return true
  end

  if has_c4() and type(SetTimer) == "function" then
    -- Returning false here would hand the launch to the return-to-this-driver
    -- path and lose the handoff to the variable lag.
    if C4MiniApps.active_handoff_timers[timer_name] then
      Log.debug("mini app native handoff already pending for app proxy " .. tostring(app_proxy_id))
      return true
    end
    C4MiniApps.active_handoff_timers[timer_name] = true
    SetTimer(timer_name, C4MiniApps.native_handoff_delay_ms, reselect)
    return true
  end
  return reselect()
end

function C4MiniApps.resolve_own_passthrough_device_id()
  if has_c4() and C4.GetBoundConsumerDevices and C4.GetDeviceID then
    local ok, consumers = pcall(function()
      return C4:GetBoundConsumerDevices(C4:GetDeviceID(), C4MiniApps.PASSTHROUGH_PROXY)
    end)
    if ok then
      local proxy_device_id = next(consumers or {})
      if proxy_device_id then
        return tonumber(proxy_device_id) or proxy_device_id
      end
    end
  end
  return nil
end

function C4MiniApps.resolve_selectable_device_id(driver_device_id)
  if has_c4() and C4.GetBoundConsumerDevices then
    local ok, consumers = pcall(function()
      return C4:GetBoundConsumerDevices(driver_device_id, C4MiniApps.PASSTHROUGH_PROXY)
    end)
    if ok then
      local proxy_device_id = next(consumers or {})
      if proxy_device_id then
        Log.debug("native Apple TV driver proxy resolved: driver=" ..
          tostring(driver_device_id) .. " proxy=" .. tostring(proxy_device_id))
        return tonumber(proxy_device_id) or proxy_device_id
      end
    else
      Log.debug("native Apple TV driver proxy lookup failed: driver=" ..
        tostring(driver_device_id) .. " err=" .. tostring(consumers))
    end
  end
  return driver_device_id
end

function C4MiniApps.verify_native_handoff(room_id, native_device_id, proxy_device_id)
  if not (has_c4() and C4.GetDeviceVariable) then
    return
  end

  local function verify()
    C4MiniApps.active_handoff_timers["AppleTV_verify_native_handoff_" .. tostring(room_id)] = nil
    local ok, value = pcall(function()
      return C4:GetDeviceVariable(room_id, 1000)
    end)
    local selected = ok and tonumber(value) or nil
    if C4MiniApps.same_device_id(selected, native_device_id) then
      Log.debug("mini app native handoff verified: room=" .. tostring(room_id) ..
        " selected=" .. tostring(selected))
      return
    end
    if proxy_device_id and C4MiniApps.same_device_id(selected, proxy_device_id) then
      Log.debug("mini app native handoff verified via proxy: room=" .. tostring(room_id) ..
        " selected=" .. tostring(selected) ..
        " nativeDriver=" .. tostring(native_device_id))
      return
    end
    if proxy_device_id and not C4MiniApps.same_device_id(proxy_device_id, native_device_id)
        and has_c4() and C4.SendToDevice
    then
      Log.debug("mini app native handoff falling back to driver " .. tostring(native_device_id) ..
        " in room " .. tostring(room_id) ..
        " nativeProxy=" .. tostring(proxy_device_id) ..
        " current=" .. tostring(value))
      C4:SendToDevice(room_id, "SELECT_VIDEO_DEVICE", {
        deviceid = native_device_id,
        DEVICE_ID = native_device_id,
      })
      C4MiniApps.verify_room_selection(room_id, native_device_id, "native handoff driver fallback")
      return
    end
    Log.error("mini app native handoff did not select expected device: room=" ..
      tostring(room_id) ..
      " expected=" .. tostring(native_device_id) ..
      " proxy=" .. tostring(proxy_device_id) ..
      " actual=" .. tostring(value))
  end

  if has_c4() and type(SetTimer) == "function" then
    local timer_name = "AppleTV_verify_native_handoff_" .. tostring(room_id)
    C4MiniApps.active_handoff_timers[timer_name] = true
    SetTimer(timer_name, C4MiniApps.handoff_verify_delay_ms, verify)
  else
    verify()
  end
end

function C4MiniApps.verify_room_selection(room_id, expected_device_id, reason)
  if not (has_c4() and C4.GetDeviceVariable) then
    return
  end

  local function verify()
    C4MiniApps.active_handoff_timers["AppleTV_verify_handoff_" .. tostring(room_id)] = nil
    local ok, value = pcall(function()
      return C4:GetDeviceVariable(room_id, 1000)
    end)
    local selected = ok and tonumber(value) or nil
    if selected == tonumber(expected_device_id) then
      Log.debug("mini app " .. tostring(reason or "handoff") ..
        " verified: room=" .. tostring(room_id) ..
        " selected=" .. tostring(selected))
    else
      Log.error("mini app " .. tostring(reason or "handoff") ..
        " did not select expected device: room=" .. tostring(room_id) ..
        " expected=" .. tostring(expected_device_id) ..
        " actual=" .. tostring(value))
    end
  end

  if has_c4() and type(SetTimer) == "function" then
    local timer_name = "AppleTV_verify_handoff_" .. tostring(room_id)
    C4MiniApps.active_handoff_timers[timer_name] = true
    SetTimer(timer_name, C4MiniApps.handoff_verify_delay_ms, verify)
  else
    verify()
  end
end

function C4MiniApps.after_launch_selection(app_proxy_id)
  local after_launch = Properties and Properties[C4MiniApps.after_launch_property] or C4MiniApps.after_launch_return
  if after_launch == C4MiniApps.after_launch_native then
    if C4MiniApps.select_native_apple_tv_after_launch(app_proxy_id) then
      return
    end
  end
  C4MiniApps.reselect_passthrough_if_needed(app_proxy_id)
end

function C4MiniApps.launch_service(service, app_proxy_id, options)
  options = options or {}
  local launch_id = C4MiniApps.resolve_launch_id(service)
  if launch_id then
    if C4MiniApps.is_duplicate_launch(launch_id) then
      C4MiniApps.after_launch_selection(app_proxy_id)
      return nil
    end
    Log.debug("launch mini app " .. launch_id)
    local request, frame = C4Driver.launch_app(launch_id)
    C4MiniApps.after_launch_selection(app_proxy_id)
    return request, frame
  end
  if C4MiniApps.queue_retry(service, app_proxy_id) then
    return nil
  end
  Log.error("mini app selected without a resolvable Apple TV app id: " ..
    tostring(service and (service.name or service.service_id) or "unknown"))
  return nil
end

function C4MiniApps.retry_pending_launch()
  local pending = C4MiniApps.pending_retry
  if not pending then
    return
  end
  C4MiniApps.pending_retry = nil
  Log.debug("retrying pending mini app launch after app list refresh")
  C4MiniApps.launch_service(pending.service, pending.app_proxy_id)
end

function C4MiniApps.get_relevant_universal_app_id(device_id, source)
  if not (has_c4() and C4.GetDeviceVariables) then
    return nil
  end

  local vars = C4:GetDeviceVariables(device_id)
  for _, var in pairs(vars or {}) do
    if var.name == source then
      return var.value
    end
  end

  if source ~= "APP_ID" then
    return C4MiniApps.get_relevant_universal_app_id(device_id, "APP_ID")
  end

  return nil
end

function C4MiniApps.resolve_bound_minidriver(input)
  if not (has_c4() and C4.GetDeviceID and C4.GetBoundConsumerDevices and C4.GetBoundProviderDevice) then
    return nil
  end

  local consumers = C4:GetBoundConsumerDevices(C4:GetDeviceID(), C4MiniApps.SWITCHER_PROXY) or {}
  local proxy_device_id = next(consumers)
  if not proxy_device_id then
    return nil
  end

  local app_proxy_id = C4:GetBoundProviderDevice(proxy_device_id, input)
  if not app_proxy_id then
    return nil
  end

  local app_device_id = C4:GetBoundProviderDevice(app_proxy_id, 5001)
  if not app_device_id then
    return nil
  end

  return {
    service_id = C4MiniApps.get_relevant_universal_app_id(app_device_id, C4MiniApps.MINIAPP_TYPE),
    name = C4MiniApps.get_relevant_universal_app_id(app_device_id, "APP_NAME"),
    service_ids = C4MiniApps.collect_service_ids(app_device_id),
    app_proxy_id = app_proxy_id,
    app_device_id = app_device_id,
  }
end

-- Control4 Mini Apps carry a service id per TV platform and no Apple TV key, so
-- MINIAPP_TYPE and APP_ID never resolve and APP_NAME goes stale. Other
-- platforms' values are better: Android often shares Apple's bundle id.
function C4MiniApps.collect_service_ids(device_id)
  if not (has_c4() and C4.GetDeviceVariables) then
    return {}
  end
  local ok, vars = pcall(function() return C4:GetDeviceVariables(device_id) end)
  if not ok then
    return {}
  end
  local values, seen = {}, {}
  for _, var in pairs(vars or {}) do
    local var_name = tostring(var and var.name or "")
    local value = var and var.value
    if var_name:match("^UM_") and type(value) == "string" and value ~= "" and not seen[value] then
      seen[value] = true
      values[#values + 1] = value
    end
  end
  -- GetDeviceVariables has no defined order; sort so resolution is repeatable.
  table.sort(values)
  return values
end

local function strip_launch_verb_prefix(value)
  local without_verb = value:match("^[%u_]+%s+(%S+)$")
  if without_verb and without_verb:find(".", 1, true) then
    return without_verb
  end
  return value
end

local function looks_like_bundle_id(value)
  return value:find(".", 1, true) ~= nil and not value:find(" ", 1, true)
end

function C4MiniApps.split_service_ids(service_ids)
  local bundles, names = {}, {}
  for _, service_id in ipairs(service_ids or {}) do
    local value = strip_launch_verb_prefix(service_id)
    if looks_like_bundle_id(value) then
      bundles[#bundles + 1] = value
    else
      names[#names + 1] = value
    end
  end
  return bundles, names
end

function C4MiniApps.resolve_miniapp_service(binding_id, params)
  local bound = C4MiniApps.resolve_bound_minidriver(binding_id)
  local configured = C4MiniApps.resolve(binding_id, params)
  if not configured then
    return bound
  end
  if bound and bound.app_proxy_id then
    configured.app_proxy_id = configured.app_proxy_id or bound.app_proxy_id
    configured.app_device_id = configured.app_device_id or bound.app_device_id
  end
  return configured
end

function C4MiniApps.hide_proxy_in_all_rooms(binding_id)
  if not (has_c4() and C4.GetBoundConsumerDevices and C4.GetDevicesByC4iName and C4.SendToDevice) then
    return
  end

  local id, name = next(C4:GetBoundConsumerDevices(C4:GetDeviceID(), binding_id) or {})
  if not id then
    return
  end

  Log.debug("hiding proxy " .. tostring(name) .. " in all rooms")
  for room_id in pairs(C4:GetDevicesByC4iName("roomdevice.c4i") or {}) do
    C4:SendToDevice(room_id, "SET_DEVICE_HIDDEN_STATE", {
      PROXY_GROUP = "ALL",
      DEVICE_ID = id,
      IS_HIDDEN = true,
    })
  end
end

function C4MiniApps.register_rooms()
  if not (has_c4() and C4.GetDevicesByC4iName and C4.GetDeviceVariable) then
    return
  end

  local rooms = C4:GetDevicesByC4iName("roomdevice.c4i") or {}
  C4MiniApps.room_sources = {}
  for room_id in pairs(rooms) do
    C4MiniApps.room_sources[room_id] = tonumber(C4:GetDeviceVariable(room_id, 1000)) or 0
    RegisterVariableListener(room_id, 1000, function(idDevice, _, strValue)
      C4MiniApps.room_sources[idDevice] = tonumber(strValue) or 0
      if C4Driver.MSP then C4Driver.MSP.room_source_changed(idDevice, strValue) end
    end)
  end
end

function C4MiniApps.reselect_passthrough_if_needed(app_proxy_id)
  if not (has_c4() and C4.GetBoundConsumerDevices and C4.SendToDevice) then
    return
  end

  local passthrough_proxy_device_id = C4MiniApps.resolve_own_passthrough_device_id()
  if not passthrough_proxy_device_id then
    return
  end

  local function reselect()
    C4MiniApps.active_handoff_timers["AppleTV_reselect_passthrough_" .. tostring(app_proxy_id)] = nil
    for room_id, device_id in pairs(C4MiniApps.room_sources or {}) do
      if device_id == app_proxy_id then
        C4:SendToDevice(room_id, "SELECT_VIDEO_DEVICE", {
          deviceid = passthrough_proxy_device_id,
          DEVICE_ID = passthrough_proxy_device_id,
        })
        C4MiniApps.verify_room_selection(room_id, passthrough_proxy_device_id, "return to this driver")
      end
    end
  end

  if has_c4() and type(SetTimer) == "function" then
    -- One per app proxy, so two rooms launching together both come back.
    local timer_name = "AppleTV_reselect_passthrough_" .. tostring(app_proxy_id)
    C4MiniApps.active_handoff_timers[timer_name] = true
    SetTimer(timer_name, 500, reselect)
  else
    reselect()
  end
end

function C4MiniApps.normalize_proxy_button(command, params)
  params = params or {}
  local action = params.ACTION or params.action or params.INPUT_ACTION or params.input_action
  if command:match("^START_") then
    action = "down"
    command = command:gsub("^START_", "")
  elseif command:match("^STOP_") then
    action = "up"
    command = command:gsub("^STOP_", "")
  elseif command:match("^END_") then
    action = "up"
    command = command:gsub("^END_", "")
  elseif params.BEGIN then
    action = "down"
  elseif params.DURATION then
    action = "up"
  end
  return command, action
end

-- Choices in the button properties, as HID buttons.
C4MiniApps.BUTTON_CHOICES = {
  ["Home"] = "HOME", ["TV/Home"] = "HOME", ["Menu"] = "MENU", ["Back"] = "MENU",
  ["Guide"] = "GUIDE", ["Select"] = "SELECT", ["Play/Pause"] = "PLAY_PAUSE",
  ["Up"] = "UP", ["Down"] = "DOWN", ["Left"] = "LEFT", ["Right"] = "RIGHT",
  ["Control Center"] = "HOME", ["App Switcher"] = "HOME",
  ["Next Track"] = "NEXT_TRACK", ["Previous Track"] = "PREVIOUS_TRACK",
}
C4MiniApps.CHOICE_GESTURES = { ["Control Center"] = "hold", ["App Switcher"] = "double" }

-- Control4 sends the colour buttons as PROGRAM_A to PROGRAM_D.
C4MiniApps.COMMAND_ALIASES = {
  PROGRAM_A = "RED", PROGRAM_B = "GREEN", PROGRAM_C = "YELLOW", PROGRAM_D = "BLUE",
  EXIT = "BACK", PLAY_TOGGLE = "PLAY_PAUSE",
}

-- Proxy commands that press a button without a property to remap them.
C4MiniApps.REMOTE_COMMANDS = {
  UP = "UP", DOWN = "DOWN", LEFT = "LEFT", RIGHT = "RIGHT",
  SELECT = "SELECT", ENTER = "SELECT", MENU = "MENU", BACK = "MENU", HOME = "HOME", GUIDE = "GUIDE",
  PLAY_PAUSE = "PLAY_PAUSE",
  SKIP_FWD = "RIGHT", SKIP_REV = "LEFT",
  SCAN_FWD = "RIGHT", SCAN_REV = "LEFT",
  PULSE_CH_UP = "CHANNEL_UP", PULSE_CH_DOWN = "CHANNEL_DOWN",
  CH_UP = "CHANNEL_UP", CH_DOWN = "CHANNEL_DOWN",
  PAGE_UP = "PAGE_UP", PAGE_DOWN = "PAGE_DOWN",
}

-- The PLAY_PAUSE button toggles, so a PLAY while playing would pause. These don't.
-- tvOS has no stop, so STOP pauses.
C4MiniApps.MEDIA_COMMANDS = { PLAY = "PLAY", PAUSE = "PAUSE", STOP = "PAUSE" }

-- Returns the HID button, whether a property decided it ("Do Nothing" included),
-- and "hold" or "double" for the choices that are not a plain press.
function C4MiniApps.mapped_button(command)
  local property_name = C4MiniApps.button_properties[command] or (command .. " Button")
  local configured = Properties and Properties[property_name] or C4MiniApps.button_defaults[command]
  if not configured or configured == "" then return nil, false end
  if configured == "Do Nothing" then return nil, true end
  local hid = C4MiniApps.BUTTON_CHOICES[configured]
  if not hid then
    Log.error("unknown " .. property_name .. " mapping: " .. tostring(configured))
  end
  return hid, true, C4MiniApps.CHOICE_GESTURES[configured]
end

function C4MiniApps.launch_selected(service, where)
  if service then return C4MiniApps.launch_service(service, service.app_proxy_id) end
  Log.error("mini app selected without a service id on " .. where)
  return nil
end

function C4MiniApps.room_on()
  C4Driver.connect_companion_if_needed()
  C4Driver.ensure_airplay_monitor_for_room("room on")
  C4Driver.request_menu_tap_on_select()
end

function C4MiniApps.room_off(action)
  C4Driver.cancel_menu_tap_on_select("room off")
  C4Driver.drop_deferred_launch("room off")
  C4Driver.release_held_button("room off")
  local hid = C4MiniApps.mapped_button("OFF")
  if hid then
    C4Driver.ensure_companion_client_if_paired()
    if not C4MiniApps.is_duplicate_power_off_action(hid) then
      Log.debug("power-off action queued: " .. hid)
      Companion.button_action(hid, action, { priority = true })
    end
  end
  C4Driver.stop_airplay_monitor("room off")
end

function C4MiniApps.handle_proxy_command(binding_id, command, params)
  if binding_id == nil or command == nil then return nil end
  if command == "BINDING_CHANGE_ACTION" or command == "CONNECT_OUTPUT" then return nil end
  params = params or {}

  if binding_id == C4MiniApps.SWITCHER_PROXY and command == "PASSTHROUGH" then
    binding_id = C4MiniApps.PASSTHROUGH_PROXY
    command = params.PASSTHROUGH_COMMAND
  end
  local action
  command, action = C4MiniApps.normalize_proxy_button(tostring(command or ""), params)
  command = C4MiniApps.COMMAND_ALIASES[command] or command

  if binding_id == C4MiniApps.SWITCHER_PROXY and command == "SET_INPUT" then
    local input = tonumber(params.INPUT)
    if input and C4MiniApps.is_binding(input) then
      return C4MiniApps.launch_selected(
        C4MiniApps.resolve_bound_minidriver(input) or C4MiniApps.bindings[input], "input " .. input)
    end
  end
  if C4MiniApps.is_binding(binding_id) then
    return C4MiniApps.launch_selected(
      C4MiniApps.resolve_miniapp_service(binding_id, params), "binding " .. tostring(binding_id))
  end

  if command == "ON" then return C4MiniApps.room_on() end
  if command == "OFF" then return C4MiniApps.room_off(action) end

  local media_command = C4MiniApps.MEDIA_COMMANDS[command]
  if media_command then
    if C4Driver.repair_key(nil, action) or action == "up" then return nil end
    C4Driver.release_held_button("another button pressed")
    C4Driver.ensure_companion_client_if_paired()
    C4Driver.ensure_airplay_monitor_for_room("remote command")
    return { Companion.media_control(media_command) }
  end

  local hid, decided, gesture = C4MiniApps.mapped_button(command)
  if not decided then hid = C4MiniApps.REMOTE_COMMANDS[command] end
  local digit = command:match("^NUMBER_(%d)$")
  if (hid or digit) and C4Driver.repair_key(digit, action, command) then return nil end
  if hid then
    C4Driver.ensure_companion_client_if_paired()
    C4Driver.ensure_airplay_monitor_for_room("remote command")
    if gesture then
      if action == "up" then return nil end
      C4Driver.release_held_button("another button pressed")
      action = gesture
    end
    local sent, handled = C4Driver.transport_button(command, action)
    if handled then return sent end
    return C4Driver.remote_button_action(hid, action)
  end
  if not decided then Log.debug("unhandled proxy command " .. command) end
  return nil
end

return {
  C4MiniApps = C4MiniApps,
}
