-- Paste into the Apple TV driver's Lua tab in Composer while something plays,
-- with the Navigator's Now Playing card open. Prints what the driver knows,
-- then runs three steps 10 s apart; note which step changes the card.
local function upvalue(fn, want)
  for i = 1, 255 do
    local name, value = debug.getupvalue(fn, i)
    if name == nil then return nil end
    if name == want then return value end
  end
end
local C4D = upvalue(EC.CONNECT_COMPANION, "C4Driver")
local Companion = upvalue(C4D.publish_now_playing, "Companion")
local AirPlay = upvalue(C4D.set_airplay_monitor_state, "AirPlay")

print("driver v" .. tostring(C4:GetDriverConfigInfo("version")) ..
  ", AirPlay monitor=" .. tostring(AirPlay and AirPlay.monitor_state) ..
  ", playback_state=" .. tostring(Companion.playback_state) ..
  ", proxy play state=" .. tostring(Companion.proxy_play_state))
for key, value in pairs(Companion.now_playing or {}) do
  print("  now_playing." .. key .. " = " .. tostring(value))
end
print("last media info sent: " .. (tostring(Companion.media_info_key):gsub("\n", " | ")))

local image = "controller://driver/control4_apple_tv/icons/device/experience_512.png"
local function info(title)
  return { TITLE = title, ARTIST = "Probe artist", ALBUM = "Probe album", GENRE = "Probe", IMAGEURL = image }
end
local steps = {
  function()
    print("step 1: UPDATE_MEDIA_INFO only")
    C4:SendToProxy(5001, "UPDATE_MEDIA_INFO", info("Probe 1"), "COMMAND", true)
  end,
  function()
    print("step 2: PLAY, then UPDATE_MEDIA_INFO")
    C4:SendToProxy(5001, "PLAY", {})
    C4:SendToProxy(5001, "UPDATE_MEDIA_INFO", info("Probe 2"), "COMMAND", true)
  end,
  function()
    print("step 3: UPDATE_MEDIA_INFO with the default message type")
    C4:SendToProxy(5001, "UPDATE_MEDIA_INFO", info("Probe 3"))
  end,
  function()
    Companion.media_info_key = nil
    C4D.publish_now_playing()
    print("done: the driver's own media info is back")
  end,
}
local function run(i)
  steps[i]()
  if steps[i + 1] then C4:SetTimer(10000, function() run(i + 1) end) end
end
run(1)
