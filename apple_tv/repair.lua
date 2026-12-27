-- Pairing again from the remote, when the Apple TV no longer accepts the saved pairing.

local shared = require("apple_tv.shared")
local C4Driver, has_c4, Log = shared.C4Driver, shared.has_c4, shared.Log
local Companion = require("apple_tv.companion").Companion

local Repair = {
  lost = false,
  active = false,
  digits = "",
  dial = 0,
  timer = "AppleTV_repair_timeout",
  timeout_ms = 120000,
  restart_gap_ms = 3000,
}
C4Driver.repair = Repair

local CODE_LENGTH = 4
local LOST_STATE = "Pairing Lost - press a remote button to show a code on the TV"

local function publish()
  if C4Driver.MSP then C4Driver.MSP.publish() end
end

function C4Driver.clear_repair()
  C4Driver.cancel_timer(Repair.timer)
  Repair.lost, Repair.active, Repair.digits, Repair.dial, Repair.ended_at_ms = false, false, "", 0, nil
end

local function end_attempt(reason)
  Log.error("pairing from the remote ended: " .. tostring(reason))
  C4Driver.cancel_timer(Repair.timer)
  Repair.active, Repair.digits, Repair.ended_at_ms = false, "", C4Driver.now_ms()
  -- The saved credentials stay until a new pairing replaces them, so the next
  -- connection tries them again.
  C4Driver.dispose_companion_client(Companion.client)
  Companion.client = nil
  C4Driver.set_connection_state(LOST_STATE)
  publish()
end

local function submit_code()
  local client = Companion.client
  if #Repair.digits < CODE_LENGTH or not client or client.state ~= "PAIR_SETUP_AWAITING_PIN" then return end
  local ok, err = pcall(client.pair_setup_submit_pin, client, Repair.digits)
  if not ok then
    Log.error("PIN submission failed: " .. tostring(err))
    if Repair.active then end_attempt(err) end
  end
end

function C4Driver.start_repair()
  if not Repair.lost or Repair.active then return end
  if Repair.ended_at_ms and C4Driver.now_ms() - Repair.ended_at_ms < Repair.restart_gap_ms then return end
  Log.output("showing a pairing code on the Apple TV")
  local ok, err = pcall(C4Driver.pair_companion)
  if not ok then return end_attempt(err) end
  Repair.active, Repair.digits, Repair.dial = true, "", 0
  if has_c4() and type(SetTimer) == "function" then
    pcall(SetTimer, Repair.timer, Repair.timeout_ms, function()
      if Repair.active then end_attempt("no code entered") end
    end)
  end
  publish()
end

function C4Driver.repair_digit(digit)
  if not Repair.active or #Repair.digits >= CODE_LENGTH then return end
  Repair.digits, Repair.dial = Repair.digits .. digit, 0
  publish()
  submit_code()
end

-- Halo has no number buttons, so its arrows dial each digit. Presses from before
-- the code is on the TV don't count.
local function dial_key(command)
  local client = Companion.client
  if #Repair.digits >= CODE_LENGTH or not client or client.state ~= "PAIR_SETUP_AWAITING_PIN" then return end
  if command == "UP" then
    Repair.dial = (Repair.dial + 1) % 10
  elseif command == "DOWN" then
    Repair.dial = (Repair.dial - 1) % 10
  elseif command == "SELECT" or command == "ENTER" or command == "RIGHT" then
    return C4Driver.repair_digit(tostring(Repair.dial))
  elseif command == "LEFT" and Repair.digits ~= "" then
    Repair.dial = tonumber(Repair.digits:sub(-1))
    Repair.digits = Repair.digits:sub(1, -2)
  else
    return
  end
  publish()
end

-- A remote key. Returns true when re-pairing used it.
function C4Driver.repair_key(digit, action, command)
  if not Repair.lost then return false end
  if action == "up" then return true end
  if not Repair.active then
    C4Driver.start_repair()
  elseif digit then
    C4Driver.repair_digit(digit)
  else
    dial_key(command)
  end
  return true
end

-- A row picked in the on-screen list. Returns the screen to show next.
function C4Driver.repair_pick(choice)
  if choice == "start" then
    C4Driver.start_repair()
  elseif choice == "clear" then
    if #Repair.digits < CODE_LENGTH then Repair.digits = "" end
    publish()
  else
    C4Driver.repair_digit(choice)
    if #Repair.digits >= CODE_LENGTH or not Repair.active then return "#nowplaying" end
  end
  return "AppsScreen"
end

function C4Driver.note_pairing_state(client, state)
  if state == "SESSION_ACTIVE" then
    if Repair.lost then
      C4Driver.clear_repair()
      publish()
    end
  elseif client.pairing_rejected then
    client.pairing_rejected = nil
    client.pending_commands = {}
    Repair.lost = true
    C4Driver.set_connection_state(LOST_STATE)
    publish()
  elseif Repair.active and Companion.client == client then
    if state == "PAIR_SETUP_AWAITING_PIN" then
      submit_code()
    elseif state == "PAIR_SETUP_FAILED" or state == "ERROR" or state == "DISCONNECTED" then
      end_attempt(client.state_detail or state)
    end
  end
end

function Repair.code_text()
  return Repair.digits .. string.rep("_", CODE_LENGTH - #Repair.digits)
end

-- What the on-screen remote shows instead of now playing, or nil.
function Repair.banner()
  if not Repair.lost then return nil end
  if not Repair.active then
    return "Apple TV needs pairing", "Press any remote button to show a code on the TV"
  end
  if #Repair.digits >= CODE_LENGTH then return "Checking the code", "" end
  local rest = string.rep(" _", CODE_LENGTH - #Repair.digits - 1)
  return "Code: " .. Repair.digits:gsub("%d", "%0 ") .. "[" .. Repair.dial .. "]" .. rest,
    "Up/down changes the digit, select enters it"
end

-- Rows for the on-screen list: { choice, title, subtitle }.
function Repair.rows()
  if not Repair.active then
    return { { "start", "Pair the Apple TV again", "Shows a code on the TV to enter here" } }
  end
  local rows = { { "clear", "Code: " .. Repair.code_text(), "Enter the code on the TV. Pick this row to start over" } }
  for digit = 1, 10 do
    rows[#rows + 1] = { tostring(digit % 10), tostring(digit % 10), "" }
  end
  return rows
end

return {
  Repair = Repair,
}
