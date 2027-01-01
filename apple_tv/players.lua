local shared = require("apple_tv.shared")
local C4Driver, Log = shared.C4Driver, shared.Log
local Companion = require("apple_tv.companion").Companion
local MSP = require("apple_tv.now_playing").MSP

local PLAYING, STOPPED, SEEKING = 1, 3, 5
local SCREENSAVER, HOME_SCREEN = 2, 4
local NO_APP = ""
local LAUNCH_SETTLE_MS = 10000
local PAUSE_AFTER_HOME_MS = 10000

-- active: nil until the Apple TV names its now playing app, false when it has none.
-- foreground: the app on screen when it isn't the now playing app.
local Players = { clients = {}, active = nil, foreground = nil }
C4Driver.players = Players

function Players.connection_reset()
  Players.clients = {}
  Players.has_player_states = nil
  Players.unscoped_state = nil
  Players.active = nil
  C4Driver.auto_room_off.playback_changed()
end

function Players.forget()
  Players.connection_reset()
  Players.foreground = nil
  Players.launched_at_ms = nil
  Players.home_at_ms = nil
end

local function client_for(update)
  local client = Players.clients[update.client]
  if not client then
    client = { key = update.client, players = {} }
    Players.clients[update.client] = client
  end
  client.app_bundle = update.app_bundle or client.app_bundle
  client.app_name = update.app_name or client.app_name
  return client
end

local function current_player(client)
  return client.players[client.active_player or client.latest_player]
end

function Players.any_playing()
  if Players.unscoped_state == PLAYING or Players.unscoped_state == SEEKING then return true end
  for _, client in pairs(Players.clients) do
    for id, player in pairs(client.players) do
      if not client.active_player or id == client.active_player then
        if player.playback_state == PLAYING or player.playback_state == SEEKING then return true end
      end
    end
  end
  return false
end

local function is_playing(client)
  local player = current_player(client)
  return player ~= nil and player.playback_state == PLAYING
end

local function is_link(target)
  return target:match("^%a[%w+.-]*:") ~= nil
end

local function is_shown(client)
  if Players.foreground then return Players.foreground == client.key end
  return Players.active == nil or Players.active == client.key
end

local function show(client)
  C4Driver.apply_airplay_mrp_update({ app_bundle = client.app_bundle, app_name = client.app_name })
  local player = current_player(client)
  Companion.now_playing = player and player.now_playing or {}
  C4Driver.publish_now_playing()
  if player and player.playback_state then C4Driver.set_playback_state(player.playback_state) end
end

local function show_nothing(app_key)
  if app_key == nil or (Companion.current_app and Companion.current_app.identifier == app_key) then
    Companion.current_app = nil
    C4Driver.publish_current_app()
  end
  Companion.now_playing = {}
  C4Driver.publish_now_playing()
end

local function show_home()
  Players.home_at_ms = nil
  Players.foreground = NO_APP
  MSP.publish_once(show_nothing)
end

local function paused_by_home()
  local home_at = Players.home_at_ms
  return home_at ~= nil and Companion.playback_state ~= PLAYING and
    C4Driver.now_ms() - home_at < PAUSE_AFTER_HOME_MS
end

local events = {}

function events.active_client(update)
  local previous = Players.active
  if not update.client then
    Players.active = false
    if previous ~= false and not Players.foreground then
      show_nothing(previous)
      C4Driver.set_playback_state(STOPPED)
    end
    return
  end
  local client = client_for(update)
  Players.active = client.key
  local foreground = Players.foreground
  if foreground then
    local link_opened_app = is_link(foreground) and previous ~= nil and previous ~= client.key
    if foreground ~= client.key and not link_opened_app and not is_playing(client) then return end
    Players.foreground = nil
  elseif previous == client.key then
    return
  end
  show(client)
end

function events.remove_client(update)
  if not update.client then return end
  Players.clients[update.client] = nil
  if Players.active == update.client then events.active_client({}) end
end

function events.active_player(update)
  if not update.client then return end
  local client = client_for(update)
  if client.active_player == update.player then return end
  client.active_player = update.player
  if is_shown(client) and current_player(client) then show(client) end
end

function events.remove_player(update)
  local client = update.client and Players.clients[update.client]
  if not client then return end
  local id = update.player or ""
  local was_current = id == (client.active_player or client.latest_player)
  client.players[id] = nil
  if client.active_player == id then client.active_player = nil end
  if client.latest_player == id then client.latest_player = nil end
  if was_current and is_shown(client) then show(client) end
end

function events.client_info(update)
  if not update.client then return end
  local client = client_for(update)
  if Players.active == client.key and is_shown(client) then
    C4Driver.apply_airplay_mrp_update({ app_bundle = client.app_bundle, app_name = client.app_name })
  end
end

local function state_changed(update)
  local client = client_for(update)
  local id = update.player or ""
  local was_playing = is_playing(client)
  local player = client.players[id] or {}
  client.players[id] = player
  if not client.active_player then client.latest_player = id end
  player.now_playing = C4Driver.merge_now_playing(player.now_playing, update) or player.now_playing
  if update.playback_state and update.playback_state ~= 0 then
    Players.has_player_states = true
    Players.unscoped_state = nil
    player.playback_state = update.playback_state
  end

  if player ~= current_player(client) then return end
  if is_shown(client) then
    C4Driver.apply_airplay_mrp_update(update)
    if paused_by_home() then show_home() end
    return
  end

  local started = is_playing(client) and (not was_playing or is_link(Players.foreground or ""))
  if started and Players.foreground and (Players.active == nil or Players.active == client.key) then
    Players.foreground = nil
    return show(client)
  end
  Log.debug("now playing from " .. client.key .. " kept in the background")
end

function Players.update(update)
  if update.event then return events[update.event](update) end
  if update.client then return state_changed(update) end
  -- The display proxy can retain PLAY across reconnects. Only trust this session.
  if not Players.has_player_states and update.playback_state and update.playback_state ~= 0 then
    Players.unscoped_state = update.playback_state
  end
  return C4Driver.apply_airplay_mrp_update(update)
end

function Players.app_opened(identifier)
  Players.launched_at_ms = C4Driver.now_ms()
  Players.home_at_ms = nil
  local client = Players.clients[identifier]
  if client and Players.active == identifier then
    Players.foreground = nil
    return show(client)
  end
  Players.foreground = identifier
  Companion.now_playing = {}
  C4Driver.publish_now_playing()
end

function Players.display_changed(state)
  if state ~= HOME_SCREEN or Companion.playback_state == PLAYING then return end
  local launched_at = Players.launched_at_ms
  if launched_at and C4Driver.now_ms() - launched_at < LAUNCH_SETTLE_MS then return end
  show_home()
end

function Players.home_pressed()
  local display = Companion.attention_state
  if display and display <= SCREENSAVER then return end
  if Companion.playback_state == PLAYING then
    Players.home_at_ms = C4Driver.now_ms()
  else
    show_home()
  end
end

return {
  Players = Players,
}
