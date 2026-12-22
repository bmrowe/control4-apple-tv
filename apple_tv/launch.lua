-- Launching apps, with wake, confirmation and retry.

local shared = require("apple_tv.shared")
local C4Driver, has_c4, Log = shared.C4Driver, shared.has_c4, shared.Log
local Companion = require("apple_tv.companion").Companion

function C4Driver.launch_app(bundle_id_or_url)
  C4Driver.ensure_companion_client_if_paired()
  C4Driver.ensure_airplay_monitor_for_room("launch app")
  return C4Driver.start_launch(bundle_id_or_url)
end

-- Scoped to the issuing session generation so a confirmed launch never fires
-- again over an app the user switched to out-of-band.
function C4Driver.start_launch(target)
  C4Driver.cancel_menu_tap_on_select("app launch")
  C4Driver.drop_deferred_launch("newer launch")
  Companion.launch.pending = {
    target = target,
    attempts = 1,
    generation = Companion.session_generation or 0,
    confirmed = false,
  }
  Log.debug(string.format("launch start: target=%s attempt=1/%d gen=%d",
    tostring(target), Companion.launch.max_attempts, Companion.launch.pending.generation))
  local request, frame = C4Driver.send_launch(target)
  C4Driver.arm_launch_confirm()
  return request, frame
end

function C4Driver.companion_ready_for_commands()
  local client = Companion.client
  return (client and client.is_ready_for_commands and client:is_ready_for_commands()) and true or false
end

-- Waking the Apple TV is what makes its session available, so the launch that
-- causes the reconnect has nothing to send on until that reconnect lands.
function C4Driver.defer_launch(target)
  Companion.launch.deferred = { target = target, at_ms = C4Driver.now_ms() }
  Log.debug("launch deferred until the Companion session is ready: target=" .. tostring(target))
end

function C4Driver.drop_deferred_launch(reason)
  if not Companion.launch.deferred then return false end
  Log.debug("deferred launch dropped (" .. tostring(reason or "superseded") .. "): target=" ..
    tostring(Companion.launch.deferred.target))
  Companion.launch.deferred = nil
  return true
end

function C4Driver.flush_deferred_launch()
  local deferred = Companion.launch.deferred
  if not deferred then return false end
  Companion.launch.deferred = nil

  local age = C4Driver.now_ms() - (deferred.at_ms or 0)
  if age < 0 or age > Companion.launch.defer_window_ms then
    Log.debug("deferred launch dropped as stale: target=" .. tostring(deferred.target) ..
      " age=" .. tostring(age) .. "ms")
    return false
  end

  Log.debug("re-issuing deferred launch now that the session is ready: target=" ..
    tostring(deferred.target))
  C4Driver.start_launch(deferred.target)
  return true
end

-- A sleeping Apple TV acks _launchApp without bringing the app up. WAKE is not
-- a navigation event, so unlike MENU it cannot back out of the opening app.
function C4Driver.wake_before_launch()
  if not C4Driver.companion_ready_for_commands() then
    return false
  end
  Log.debug("sending WAKE before launch")
  Companion.button_action("WAKE", nil, { priority = true, no_queue = true })
  return true
end

function C4Driver.send_launch(target)
  if not C4Driver.companion_ready_for_commands() then
    C4Driver.defer_launch(target)
  end
  C4Driver.wake_before_launch()
  return Companion.launch_app(target, {
    no_queue = true,
    on_response = function()
      C4Driver.confirm_launch(target, "ack")
    end,
    on_error = function(message)
      C4Driver.on_launch_error(target, message and message._em)
    end,
  })
end

function C4Driver.arm_launch_confirm()
  local pending = Companion.launch.pending
  if not pending then return end
  C4Driver.cancel_timer(Companion.launch.timer)
  if not (has_c4() and type(SetTimer) == "function") then return end
  local generation, attempt = pending.generation, pending.attempts
  local ok, err = pcall(SetTimer, Companion.launch.timer, Companion.launch.confirm_timeout_ms, function()
    C4Driver.on_launch_timeout(generation, attempt)
  end)
  if not ok then
    Log.debug("launch confirm timer unavailable: " .. tostring(err))
  end
end

function C4Driver.on_launch_timeout(generation, attempt)
  local pending = Companion.launch.pending
  if not pending or pending.confirmed then return end
  -- Ignore a timer left over from a superseded attempt.
  if pending.generation ~= generation or pending.attempts ~= attempt then return end
  if (Companion.session_generation or 0) ~= generation then
    return C4Driver.reset_launch("session changed before confirm")
  end
  Log.debug("launch unconfirmed within " .. tostring(Companion.launch.confirm_timeout_ms) ..
    "ms: target=" .. tostring(pending.target))
  C4Driver.retry_launch("timeout")
end

function C4Driver.on_launch_error(target, err_message)
  local pending = Companion.launch.pending
  if not pending or pending.confirmed or pending.target ~= target then return end
  Log.debug("launch rejected by Apple TV: target=" .. tostring(target) ..
    " error=" .. tostring(err_message))
  C4Driver.retry_launch("error")
end

function C4Driver.confirm_launch(target, reason)
  local pending = Companion.launch.pending
  if not pending or pending.confirmed or pending.target ~= target then return end
  pending.confirmed = true
  Log.debug("launch confirmed (" .. tostring(reason) .. "): target=" .. tostring(target))
  -- Publish "Current App" only now that we have evidence the launch took (an
  -- ack, or a foreground event). The foreground path has already set current_app
  -- to the same value; re-affirming it here covers ack-first confirmation.
  Companion.set_current_app(target)
  C4Driver.publish_current_app()
  C4Driver.reset_launch("confirmed")
end

function C4Driver.retry_launch(reason)
  local pending = Companion.launch.pending
  if not pending or pending.confirmed then return end
  if pending.attempts >= Companion.launch.max_attempts then
    Log.debug(string.format("launch giving up after %d attempt(s) (%s): target=%s",
      pending.attempts, tostring(reason), tostring(pending.target)))
    return C4Driver.reset_launch("exhausted")
  end
  pending.attempts = pending.attempts + 1
  Log.debug(string.format("launch retry %d/%d (%s): target=%s",
    pending.attempts, Companion.launch.max_attempts, tostring(reason), tostring(pending.target)))
  C4Driver.send_launch(pending.target)
  C4Driver.arm_launch_confirm()
end

function C4Driver.reset_launch(reason)
  if Companion.launch.pending then
    Log.debug("launch tracking cleared (" .. tostring(reason) .. "): target=" ..
      tostring(Companion.launch.pending.target))
  end
  Companion.launch.pending = nil
  C4Driver.cancel_timer(Companion.launch.timer)
end

function C4Driver.note_current_app_observed(observed_identifier)
  local pending = Companion.launch.pending
  if not pending or pending.confirmed then return end
  if not observed_identifier or observed_identifier == "" then return end
  if observed_identifier == pending.target then
    C4Driver.confirm_launch(pending.target, "foreground")
  else
    -- A foreground report for an app we did not launch means the user moved on
    -- out-of-band (voice, remote). Abandon rather than retry over their choice.
    Log.debug("launch superseded by external app change: pending=" ..
      tostring(pending.target) .. " observed=" .. tostring(observed_identifier))
    C4Driver.reset_launch("superseded")
  end
end

function C4Driver.refresh_app_list()
  C4Driver.ensure_companion_client_if_paired()
  C4Driver.ensure_airplay_monitor_for_room("refresh app list")
  return Companion.fetch_apps()
end

function C4Driver.launch_app_selection(selection)
  selection = tostring(selection or "")
  local app_id, err = Companion.resolve_app_selection(selection)
  if not app_id and Companion.looks_like_launch_identifier(selection) then
    app_id = selection
  end
  if not app_id then
    err = err or "enter a bundle id, URL, or app name from the Launch App list"
    Log.error("Launch App failed: " .. tostring(err))
    error(err)
  end
  return C4Driver.launch_app(app_id)
end

function C4Driver.launch_selected_app()
  local selection = Properties and (Properties["Launch App"] or Properties["Selected App"]) or ""
  if selection == "" then selection = C4Driver.last_selected_app or "" end
  return C4Driver.launch_app_selection(selection)
end

-- Picking a row launches it, then clears the pick so the same app can be
-- picked again. Late init replays every property, so only later picks count.
function C4Driver.on_launch_app_picked(value)
  if not C4Driver.properties_replayed or not value or value == "" then return end
  C4Driver.last_selected_app = value
  C4Driver.update_property("Launch App", "")
  local ok, err = pcall(C4Driver.launch_app_selection, value)
  if not ok then Log.debug("Launch App pick not launched: " .. tostring(err)) end
end
