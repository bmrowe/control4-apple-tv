local shared = require("apple_tv.shared")
local C4Driver = shared.C4Driver
local Companion = require("apple_tv.companion").Companion
local MSP = require("apple_tv.now_playing").MSP

local PLAYING, PAUSED, STOPPED, INTERRUPTED, SEEKING = 1, 2, 3, 4, 5
local VOLUME_ONLY = 0x100
local SCREENSAVER, HOME_SCREEN = 2, 4
local PAUSE_AFTER_HOME_MS = 10000
local Players = { clients = {} }
local back_at, launched, launched_at
local BACK_WINDOW_MS, LAUNCH_WINDOW_MS = 2500, 10000
local session, pending_player, waiting_resume
local PLAYER_SWITCH_MS = 2500
local initial_snapshot, pending_title = true, nil

local function confirm(player)
  session, pending_player, waiting_resume = player, nil, nil
  initial_snapshot, pending_title = false, nil
end

local function fresh_playback(player)
  return player and player == pending_player and player.playback_state == PLAYING and
    C4Driver.now_ms() - player.started_at <= PLAYER_SWITCH_MS
end

C4Driver.players = Players

function Players.forget()
  back_at, launched, launched_at = nil, nil, nil
  Players.visible = nil
  confirm(nil)
  initial_snapshot = true
  Players.clients = {}
  Players.has_player_states = nil
  Players.unscoped_state = nil
  Players.active = nil
  Players.home_at_ms = nil
  C4Driver.auto_room_off.playback_changed()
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

local function recent(at, window)
  return at and C4Driver.now_ms() - at <= window
end

local function selected(client)
  return Players.active == nil or Players.active == client.key
end

function Players.has_app()
  return Players.visible ~= nil or (launched ~= nil and not launched:match("^%a[%w+.-]*:"))
end

local function hide()
  waiting_resume = nil
  if Players.visible and recent(back_at, BACK_WINDOW_MS) then
    Players.visible.exited = true
    back_at = nil
  end
  Players.visible = nil
  if not launched then
    Companion.current_app = nil
    C4Driver.publish_current_app()
  end
  Companion.now_playing = {}
  C4Driver.publish_now_playing()
end

function Players.connection_reset()
  local target, at = launched, launched_at
  local had_media = session or Players.active or launched or next(Players.clients)
  Players.forget()
  if recent(at, LAUNCH_WINDOW_MS) then
    initial_snapshot = false
    launched, launched_at = target, at
  elseif had_media then
    MSP.publish_once(hide)
  end
end

function Players.back_pressed()
  initial_snapshot, pending_title = false, nil
  if Companion.attention_state and Companion.attention_state <= SCREENSAVER then return end
  waiting_resume = nil
  if launched then
    launched, launched_at = nil, nil
    return MSP.publish_once(hide)
  end
  if Players.visible then back_at = C4Driver.now_ms() end
end

local function show(client, player)
  Players.visible = player
  launched, launched_at = nil, nil
  C4Driver.apply_airplay_mrp_update({ app_bundle = client.app_bundle, app_name = client.app_name })
  Companion.now_playing = player.now_playing or {}
  C4Driver.publish_now_playing()
  C4Driver.set_playback_state(player.playback_state)
end

local function start(client, player)
  confirm(player)
  player.exited = nil
  show(client, player)
end

function Players.controls_changed()
  if Companion.media_flags == VOLUME_ONLY then
    if Players.visible and (Players.visible.playback_state ~= PLAYING or recent(back_at, BACK_WINDOW_MS)) then
      MSP.publish_once(hide)
    end
    return
  end
  local resume = waiting_resume
  if not resume or not Companion.media_flags or Companion.media_flags == 0 then return end
  waiting_resume = nil
  local client = Players.clients[resume.client]
  if client and selected(client) and session and current_player(client) == session and
      session.playback_state == PLAYING and recent(resume.at, PLAYER_SWITCH_MS) then
    MSP.publish_once(function() start(client, session) end)
  end
end

local function show_home()
  initial_snapshot, pending_title = false, nil
  back_at, launched, launched_at = nil, nil, nil
  Players.home_at_ms = nil
  pending_player = nil
  MSP.publish_once(hide)
end

local function initial_pause(client, player)
  return initial_snapshot and Players.active == client.key and Companion.media_flags ~= VOLUME_ONLY and
    player and player.playback_state == PAUSED and player.now_playing and player.now_playing.title
end

local events = {}

function events.active_client(update)
  local previous = Players.active
  Players.active = update.client or false
  if not update.client or (previous and previous ~= update.client) then
    initial_snapshot = false
    if pending_title and pending_title.client ~= update.client then pending_title = nil end
  end
  if launched and launched ~= Players.active and previous ~= Players.active and not recent(launched_at, LAUNCH_WINDOW_MS) then
    launched, launched_at = nil, nil
  end
  if not update.client then
    if previous ~= false then
      hide()
      C4Driver.set_playback_state(STOPPED)
    end
    return
  end
  local client = client_for(update)
  local player = current_player(client)
  if fresh_playback(player) or initial_pause(client, player) then return start(client, player) end
  if previous == client.key or (player and player == Players.visible) or
      (waiting_resume and waiting_resume.client == client.key and player == session) then return end
  hide()
  if player and (player.playback_state == PAUSED or player.playback_state == INTERRUPTED) then
    C4Driver.set_playback_state(player.playback_state)
  end
end

function events.remove_client(update)
  if not update.client then return end
  local client = Players.clients[update.client]
  Players.clients[update.client] = nil
  if Players.active == update.client then events.active_client({})
  elseif client and Players.visible and current_player(client) == Players.visible then hide() end
end

function events.active_player(update)
  if not update.client then return end
  local client = client_for(update)
  if client.active_player == update.player then return end
  client.active_player = update.player
  if not selected(client) then return end
  local player = current_player(client)
  if fresh_playback(player) or initial_pause(client, player) then return start(client, player) end
  if waiting_resume and waiting_resume.client == client.key and player ~= session then waiting_resume = nil end
  if Players.active == client.key and Players.visible ~= player and not waiting_resume then hide() end
end

function events.remove_player(update)
  local client = update.client and Players.clients[update.client]
  if not client then return end
  local id = update.player or ""
  local player = client.players[id]
  client.players[id] = nil
  if client.active_player == id then client.active_player = nil end
  if client.latest_player == id then client.latest_player = nil end
  if player and player == Players.visible then hide() end
end

function events.client_info(update)
  if not update.client then return end
  local client = client_for(update)
  if Players.visible and current_player(client) == Players.visible then show(client, Players.visible) end
end

local function take_pending_title(player, update)
  if not pending_title or pending_title.player ~= player then return end
  local pending = pending_title
  pending_title = nil
  if update.playback_state ~= PLAYING or update.title or not recent(pending.at, PLAYER_SWITCH_MS) then return end
  local item = pending.update
  if item.item_id and update.item_id and item.item_id ~= update.item_id then return end
  return item
end

local function update_player(client, id, player, update, changed_item)
  local state = update.playback_state
  local queued
  if state and state ~= 0 then
    if not client.active_player then client.latest_player = id end
    queued = take_pending_title(player, update)
  elseif update.title and (changed_item or (player ~= Players.visible and not fresh_playback(player))) then
    pending_title = {client = client.key, player = player, at = C4Driver.now_ms(), update = update}
    return
  end
  local old_title = player.now_playing and player.now_playing.title
  local title = update.title or (queued and queued.title)
  local new_title = title and title ~= old_title
  local progress = update.elapsed and player.elapsed and update.elapsed > player.elapsed and update.rate and update.rate > 0
  player.elapsed = update.elapsed or player.elapsed
  if changed_item or state == STOPPED then
    player.now_playing = nil
    if session == player then session, waiting_resume = nil, nil end
  end
  player.item_id = update.item_id or player.item_id
  if state and state ~= 0 then
    Players.has_player_states = true
    Players.unscoped_state = nil
    player.playback_state = state
  end
  if state == PLAYING then
    if session ~= player and not fresh_playback(player) then player.now_playing = nil end
    if queued then
      player.now_playing = C4Driver.merge_now_playing(nil, queued)
      player.item_id = update.item_id or queued.item_id
    end
    player.started_at = C4Driver.now_ms()
    pending_player = player
  end
  local snapshot_pause = initial_snapshot and state == PAUSED and selected(client) and Companion.media_flags ~= VOLUME_ONLY
  local conflicting_title = player.playback_state == PAUSED and old_title and new_title and
    not (update.item_id and player.now_playing and update.item_id == player.now_playing.item_id)
  if not conflicting_title and (snapshot_pause or state == PLAYING or player == Players.visible or fresh_playback(player) or
      (waiting_resume and player == session and player.playback_state == PLAYING)) then
    player.now_playing = C4Driver.merge_now_playing(player.now_playing, update) or player.now_playing
  end
  return true, new_title, progress
end

local function state_changed(update)
  local client = client_for(update)
  local id = update.player or ""
  local player = client.players[id] or {}
  local state = update.playback_state
  local changed_item = update.item_id and player.item_id and update.item_id ~= player.item_id
  if changed_item and update.partial then return end
  client.players[id] = player
  local was_playing = player.playback_state == PLAYING
  local was_paused = player.playback_state == PAUSED
  local applied, new_title, progress = update_player(client, id, player, update, changed_item)
  if not applied then return end
  if player ~= current_player(client) or not selected(client) then return end
  if state == PLAYING then
    if launched and launched ~= client.key and was_playing and recent(launched_at, LAUNCH_WINDOW_MS)
        and not launched:match("^%a[%w+.-]*:") then
      pending_player = nil
      return
    end
    local replay = player.exited and (was_playing or update.elapsed) and not progress and not new_title
    if session == player and not Players.visible and (replay or (Companion.media_flags == VOLUME_ONLY and not new_title)) then
      pending_player = nil
      if was_paused and not replay then
        waiting_resume = { client = client.key, at = player.started_at }
      end
      return C4Driver.set_playback_state(PLAYING)
    end
    return start(client, player)
  end
  if initial_pause(client, player) then return start(client, player) end
  if not player.playback_state then return end
  if waiting_resume and player == session and player.playback_state == PLAYING then return end
  local exit = recent(back_at, BACK_WINDOW_MS) or recent(Players.home_at_ms, PAUSE_AFTER_HOME_MS)
  if player == Players.visible and session == player and (player.playback_state == PLAYING or
      (player.playback_state == PAUSED and Companion.media_flags ~= VOLUME_ONLY and not exit)) then
    return show(client, player)
  end
  if Players.active == nil and Players.visible and player ~= Players.visible then return end
  hide()
  C4Driver.set_playback_state(player.playback_state)
end

function Players.update(update)
  if update.event then return events[update.event](update) end
  if update.client then return state_changed(update) end
  if not Players.has_player_states and update.playback_state and update.playback_state ~= 0 then
    Players.unscoped_state = update.playback_state
  end
  return C4Driver.apply_airplay_mrp_update(update)
end

function Players.app_opened(identifier)
  initial_snapshot, pending_title = false, nil
  Players.home_at_ms, back_at = nil, nil
  local client = Players.clients[identifier]
  if client and Players.visible and current_player(client) == Players.visible and is_playing(client) then return end
  if not client or current_player(client) ~= session then confirm(nil) end
  launched, launched_at = identifier, C4Driver.now_ms()
  pending_player = nil
  hide()
end

function Players.display_changed(state)
  if state == HOME_SCREEN and (waiting_resume or Companion.playback_state ~= PLAYING) and not recent(launched_at, LAUNCH_WINDOW_MS) then
    show_home()
  end
end

function Players.home_pressed()
  local display = Companion.attention_state
  if display and display <= SCREENSAVER then return end
  if Players.visible and Companion.playback_state == PLAYING then
    Players.home_at_ms = C4Driver.now_ms()
  else
    show_home()
  end
end

return {
  Players = Players,
}
