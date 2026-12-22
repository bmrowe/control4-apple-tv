-- Persisted state and pairing credentials.

local shared = require("apple_tv.shared")
local Driver, has_c4, Bytes = shared.Driver, shared.has_c4, shared.Bytes

local Storage = {}
Storage.KEY = "apple_tv_companion_state"

function Storage.load()
  if has_c4() then
    return PersistGetValue(Storage.KEY, true) or {}
  end
  return Driver._test_storage or {}
end

function Storage.save(state)
  if has_c4() then
    PersistSetValue(Storage.KEY, state, true)
  else
    Driver._test_storage = state
  end
end

local Credentials = {}

function Credentials.parse(detail_string)
  if detail_string == nil or detail_string == "" then
    return {
      ltpk = "",
      ltsk = "",
      atv_id = "",
      client_id = "",
      type = "Null",
    }
  end

  local parts = {}
  for part in string.gmatch(detail_string, "([^:]+)") do
    parts[#parts + 1] = part
  end

  assert(#parts == 4, "credentials must be HAP credentials: ltpk:ltsk:atv_id:client_id")

  local credentials = {
    ltpk = Bytes.from_hex(parts[1]),
    ltsk = Bytes.from_hex(parts[2]),
    atv_id = Bytes.from_hex(parts[3]),
    client_id = Bytes.from_hex(parts[4]),
  }

  assert(credentials.ltpk ~= "" and credentials.ltsk ~= ""
    and credentials.atv_id ~= "" and credentials.client_id ~= "", "invalid HAP credentials")
  credentials.type = "HAP"
  return credentials
end

function Credentials.stringify(credentials)
  assert(type(credentials) == "table", "credentials must be a table")
  return table.concat({
    Bytes.hex(credentials.ltpk or ""),
    Bytes.hex(credentials.ltsk or ""),
    Bytes.hex(credentials.atv_id or ""),
    Bytes.hex(credentials.client_id or ""),
  }, ":")
end

return {
  Storage = Storage,
  Credentials = Credentials,
}
