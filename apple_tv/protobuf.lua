local Bytes = require("apple_tv.shared").Bytes
local codecs = require("apple_tv.codecs")
local decode_float32_le, decode_float64_le = codecs.decode_float32_le, codecs.decode_float64_le
local crypto = require("apple_tv.crypto")
local Crypto, crypto_method = crypto.Crypto, crypto.crypto_method

local PB = {}

function PB.varint(value)
  assert(type(value) == "number" and value >= 0, "protobuf varint must be unsigned")
  local out = {}
  repeat
    local byte = value % 128
    value = math.floor(value / 128)
    if value > 0 then byte = byte + 128 end
    out[#out + 1] = string.char(byte)
  until value == 0
  return table.concat(out)
end

function PB.key(field, wire_type)
  return PB.varint(field * 8 + wire_type)
end

function PB.field_varint(field, value)
  return PB.key(field, 0) .. PB.varint(value)
end

function PB.field_string(field, value)
  value = tostring(value or "")
  return PB.key(field, 2) .. PB.varint(#value) .. value
end

function PB.field_message(field, value)
  return PB.key(field, 2) .. PB.varint(#value) .. value
end

local _PB_POW2 = {}
for _i = 0, 63, 7 do _PB_POW2[_i] = 2 ^ _i end

function PB.read_varint(data, index)
  local shift = 0
  local value = 0
  while true do
    local b = data:byte(index)
    assert(b, "truncated protobuf varint")
    index = index + 1
    value = value + (b % 128) * _PB_POW2[shift]
    if b < 128 then
      return value, index
    end
    shift = shift + 7
    assert(shift <= 63, "protobuf varint too large")
  end
end

function PB.describe(data)
  local parts = {}
  local index = 1
  while index <= #data and #parts < 10 do
    local ok, key_or_err = pcall(PB.read_varint, data, index)
    if not ok then break end
    local key
    key, index = PB.read_varint(data, index)
    local field = math.floor(key / 8)
    local wire = key % 8
    if wire == 0 then
      local value
      value, index = PB.read_varint(data, index)
      parts[#parts + 1] = tostring(field) .. "=" .. tostring(value)
    elseif wire == 2 then
      local length
      length, index = PB.read_varint(data, index)
      local value = data:sub(index, index + length - 1)
      index = index + length
      local printable = value:gsub("[^%g ]", ".")
      if #printable > 48 then printable = printable:sub(1, 48) .. "..." end
      parts[#parts + 1] = tostring(field) .. "=\"" .. printable .. "\""
    else
      parts[#parts + 1] = tostring(field) .. "(wire=" .. tostring(wire) .. ")"
      break
    end
  end
  return table.concat(parts, " ")
end

local PB_MESSAGE_TYPES = {
  [1] = "SEND_COMMAND_MESSAGE",
  [2] = "SEND_COMMAND_RESULT_MESSAGE",
  [3] = "GET_STATE_MESSAGE",
  [4] = "SET_STATE_MESSAGE",
  [15] = "DEVICE_INFO_MESSAGE",
  [16] = "CLIENT_UPDATES_CONFIG_MESSAGE",
  [23] = "KEYBOARD_MESSAGE",
  [24] = "GET_KEYBOARD_SESSION_MESSAGE",
  [32] = "PLAYBACK_QUEUE_REQUEST_MESSAGE",
  [38] = "SET_CONNECTION_STATE_MESSAGE",
  [46] = "SET_NOW_PLAYING_CLIENT_MESSAGE",
  [47] = "SET_NOW_PLAYING_PLAYER_MESSAGE",
  [53] = "REMOVE_CLIENT_MESSAGE",
  [54] = "REMOVE_PLAYER_MESSAGE",
  [55] = "UPDATE_CLIENT_MESSAGE",
  [56] = "UPDATE_CONTENT_ITEM_MESSAGE",
  [58] = "UPDATE_PLAYER_MESSAGE",
  [65] = "UPDATE_OUTPUT_DEVICE_MESSAGE",
  [72] = "SET_DEFAULT_SUPPORTED_COMMANDS_MESSAGE",
}

function PB.scan(data)
  local fields = {}
  local index = 1
  while index <= #data do
    local key
    key, index = PB.read_varint(data, index)
    local field = math.floor(key / 8)
    local wire = key % 8
    local value
    if wire == 0 then
      value, index = PB.read_varint(data, index)
    elseif wire == 1 then
      value = data:sub(index, index + 7)
      index = index + 8
    elseif wire == 2 then
      local length
      length, index = PB.read_varint(data, index)
      value = data:sub(index, index + length - 1)
      index = index + length
    elseif wire == 5 then
      value = data:sub(index, index + 3)
      index = index + 4
    else
      error("unsupported protobuf wire type " .. tostring(wire))
    end
    fields[#fields + 1] = { field = field, wire = wire, value = value }
  end
  return fields
end

function PB.message(data)
  if type(data) ~= "string" then return nil end
  local message = {}
  local ok, fields = pcall(PB.scan, data)
  if not ok then return message end
  for _, item in ipairs(fields) do
    local values = message[item.field]
    if not values then
      values = {}
      message[item.field] = values
    end
    values[#values + 1] = item
  end
  return message
end

function PB.first_field(message, field, wire)
  if type(message) == "string" then message = PB.message(message) end
  for _, item in ipairs(message[field] or {}) do
    if wire == nil or item.wire == wire then return item.value end
  end
  return nil
end

function PB.submessage(message, field)
  return PB.message(PB.first_field(message, field, 2))
end

function PB.string_field(data, field)
  return PB.first_field(data, field, 2)
end

function PB.varint_field(data, field)
  return PB.first_field(data, field, 0)
end

function PB.double_field(data, field)
  local raw = PB.first_field(data, field, 1)
  return raw and #raw == 8 and decode_float64_le(raw, 1) or nil
end

function PB.float_field(data, field)
  local raw = PB.first_field(data, field, 5)
  return raw and #raw == 4 and decode_float32_le(raw, 1) or nil
end

function PB.bool_text(value)
  if value == nil then return nil end
  return value == 0 and "false" or "true"
end

function PB.summarize_now_playing_client(data)
  if not data then return nil end
  local parts = {}
  local bundle = PB.string_field(data, 2)
  local parent = PB.string_field(data, 3)
  local display = PB.string_field(data, 7)
  if bundle then parts[#parts + 1] = "bundle=" .. bundle end
  if display then parts[#parts + 1] = "name=" .. display end
  if parent then parts[#parts + 1] = "parent=" .. parent end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.summarize_now_playing_player(data)
  if not data then return nil end
  local parts = {}
  local identifier = PB.string_field(data, 1)
  local display = PB.string_field(data, 2)
  local default = PB.bool_text(PB.varint_field(data, 3))
  if identifier then parts[#parts + 1] = "player=" .. identifier end
  if display then parts[#parts + 1] = "player_name=" .. display end
  if default then parts[#parts + 1] = "default=" .. default end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.summarize_player_path(data)
  if not data then return nil end
  local parts = {}
  local client = PB.summarize_now_playing_client(PB.first_field(data, 2, 2))
  local player = PB.summarize_now_playing_player(PB.first_field(data, 3, 2))
  if client then parts[#parts + 1] = client end
  if player then parts[#parts + 1] = player end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.summarize_content_metadata(data)
  if not data then return nil end
  local parts = {}
  local title = PB.string_field(data, 1)
  local subtitle = PB.string_field(data, 2)
  local album = PB.string_field(data, 6)
  local artist = PB.string_field(data, 7)
  local series = PB.string_field(data, 63)
  local service = PB.string_field(data, 76)
  if title then parts[#parts + 1] = "title=" .. title end
  if subtitle then parts[#parts + 1] = "subtitle=" .. subtitle end
  if artist then parts[#parts + 1] = "artist=" .. artist end
  if album then parts[#parts + 1] = "album=" .. album end
  if series then parts[#parts + 1] = "series=" .. series end
  if service then parts[#parts + 1] = "service=" .. service end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.copy_content_metadata(data, target)
  if not data or type(target) ~= "table" then return end
  local title = PB.string_field(data, 1)
  local album = PB.string_field(data, 6)
  local artist = PB.string_field(data, 7)
  if title and title ~= "" then target.title = title end
  if artist and artist ~= "" then target.artist = artist end
  if album and album ~= "" then target.album = album end
end

function PB.current_queue_item(queue)
  if not queue then return nil end
  local items = {}
  for _, field in ipairs(queue[2] or {}) do
    if field.wire == 2 then
      local item = PB.message(field.value)
      local metadata = PB.submessage(item, 2)
      item.metadata = metadata
      if metadata and PB.varint_field(metadata, 27) == 1 then return item end
      items[#items + 1] = item
    end
  end
  return items[(PB.varint_field(queue, 1) or 0) + 1] or items[1]
end

function PB.artwork_url(value)
  if type(value) ~= "string" or not value:match("^https?://") then return nil end
  return (value:gsub("{w}", "600"):gsub("{h}", "600"):gsub("{c}", "bb"):gsub("{f}", "jpg"))
end

function PB.copy_content_item(item, target, with_text)
  local id = PB.string_field(item, 1)
  if id and id ~= "" then target.item_id = id end
  local metadata = item.metadata or PB.submessage(item, 2)
  if not metadata then return end
  if with_text then PB.copy_content_metadata(metadata, target) end
  local series = PB.string_field(metadata, 63)
  if series and series ~= "" then target.series = series end
  target.duration = target.duration or PB.double_field(metadata, 14)
  target.elapsed = target.elapsed or PB.double_field(metadata, 35)
  target.rate = target.rate or PB.float_field(metadata, 39)
  target.media_type = PB.varint_field(metadata, 64) or target.media_type
  target.artwork_url = PB.artwork_url(PB.string_field(metadata, 80)) or
    PB.artwork_url(PB.string_field(metadata, 70)) or target.artwork_url
end

function PB.summarize_playback_queue(data)
  if not data then return nil end
  local parts = {}
  local location = PB.varint_field(data, 1)
  if location then parts[#parts + 1] = "location=" .. tostring(location) end
  local ok, fields = pcall(PB.scan, data)
  if ok then
    for _, item in ipairs(fields) do
      if item.field == 2 and item.wire == 2 then
        local item_id = PB.string_field(item.value, 1)
        local metadata = PB.summarize_content_metadata(PB.first_field(item.value, 2, 2))
        if item_id or metadata then
          local item_parts = {}
          if item_id then item_parts[#item_parts + 1] = "id=" .. item_id end
          if metadata then item_parts[#item_parts + 1] = metadata end
          parts[#parts + 1] = "item={" .. table.concat(item_parts, " ") .. "}"
          break
        end
      end
    end
  end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.summarize_state_like(data)
  if not data then return nil end
  local parts = {}
  local metadata = PB.summarize_content_metadata(PB.first_field(data, 1, 2))
  local queue = PB.summarize_playback_queue(PB.first_field(data, 3, 2))
  local display_id = PB.string_field(data, 4)
  local display_name = PB.string_field(data, 5)
  local state = PB.varint_field(data, 6)
  local path = PB.summarize_player_path(PB.first_field(data, 9, 2))
  if display_id then parts[#parts + 1] = "display_id=" .. display_id end
  if display_name then parts[#parts + 1] = "display=" .. display_name end
  if state then parts[#parts + 1] = "playback_state=" .. tostring(state) end
  if path then parts[#parts + 1] = "path={" .. path .. "}" end
  if metadata then parts[#parts + 1] = "metadata={" .. metadata .. "}" end
  if queue then parts[#parts + 1] = "queue={" .. queue .. "}" end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.summarize_device_info(data)
  if not data then return nil end
  local parts = {}
  local name = PB.string_field(data, 2)
  local model = PB.string_field(data, 3)
  local build = PB.string_field(data, 4)
  local app = PB.string_field(data, 5)
  local media_app = PB.string_field(data, 12)
  if name then parts[#parts + 1] = "name=" .. name end
  if model then parts[#parts + 1] = "model=" .. model end
  if build then parts[#parts + 1] = "build=" .. build end
  if app then parts[#parts + 1] = "app=" .. app end
  if media_app then parts[#parts + 1] = "media_app=" .. media_app end
  return #parts > 0 and table.concat(parts, " ") or nil
end

function PB.describe_protocol_message(data)
  local message_type = PB.varint_field(data, 1)
  local type_name = PB_MESSAGE_TYPES[message_type] or ("TYPE_" .. tostring(message_type))
  local parts = { type_name }
  local identifier = PB.string_field(data, 2)
  local error_code = PB.varint_field(data, 4)
  if identifier then parts[#parts + 1] = "id=" .. identifier end
  if error_code and error_code ~= 0 then parts[#parts + 1] = "error=" .. tostring(error_code) end

  local summary
  if message_type == 4 then
    summary = PB.summarize_state_like(PB.first_field(data, 9, 2))
  elseif message_type == 15 then
    summary = PB.summarize_device_info(PB.first_field(data, 20, 2))
  elseif message_type == 46 or message_type == 55 then
    local inner = PB.first_field(data, message_type == 46 and 50 or 59, 2)
    summary = PB.summarize_now_playing_client(PB.first_field(inner or "", 1, 2))
  elseif message_type == 47 or message_type == 58 then
    local inner = PB.first_field(data, message_type == 47 and 51 or 62, 2)
    summary = PB.summarize_player_path(PB.first_field(inner or "", 1, 2))
  elseif message_type == 72 then
    summary = PB.summarize_state_like(PB.first_field(data, 75, 2))
  end
  if summary then parts[#parts + 1] = summary end
  return table.concat(parts, " ")
end

function PB.extract_protocol_update(message)
  if type(message) == "string" then message = PB.message(message) end
  local message_type = PB.varint_field(message, 1)
  local update = {}

  local function copy_client(client)
    if not client then return end
    local bundle = PB.string_field(client, 2)
    local name = PB.string_field(client, 7)
    local key = bundle and bundle ~= "" and bundle or name
    if key and key ~= "" then update.client = key end
    -- Some apps ship with their bundle id left as "$(PRODUCT_BUNDLE_IDENTIFIER)".
    if bundle and bundle:match("^%$%(.*%)$") then
      bundle = nil
      update.app_name = ""
    end
    if bundle and bundle ~= "" then update.app_bundle = bundle end
    if name and name ~= "" then update.app_name = name end
  end

  local function copy_path(path)
    if not path then return end
    copy_client(PB.submessage(path, 2))
    local player = PB.string_field(PB.submessage(path, 3) or {}, 1)
    if player and player ~= "" then update.player = player end
  end

  local function copy_now_playing_info(info)
    if not info then return end
    local album = PB.string_field(info, 1)
    local artist = PB.string_field(info, 2)
    local title = PB.string_field(info, 9)
    if title and title ~= "" then update.title = title end
    if artist and artist ~= "" then update.artist = artist end
    if album and album ~= "" then update.album = album end
    update.duration = update.duration or PB.double_field(info, 3)
    update.elapsed = update.elapsed or PB.double_field(info, 4)
    update.rate = update.rate or PB.float_field(info, 5)
  end

  local function copy_state_like(state)
    if not state then return end
    copy_now_playing_info(PB.submessage(state, 1))
    local item = PB.current_queue_item(PB.submessage(state, 3))
    if item then
      PB.copy_content_item(item, update, not (update.title or update.artist or update.album))
    end
    local playback_state = PB.varint_field(state, 6)
    if playback_state ~= nil then update.playback_state = playback_state end
    copy_path(PB.submessage(state, 9))
  end

  if message_type == 4 then
    copy_state_like(PB.submessage(message, 9))
  elseif message_type == 46 or message_type == 55 then
    local inner = PB.submessage(message, message_type == 46 and 50 or 59)
    copy_client(PB.submessage(inner or {}, 1))
    update.event = message_type == 46 and "active_client" or "client_info"
  elseif message_type == 47 or message_type == 54 then
    copy_path(PB.submessage(PB.submessage(message, message_type == 47 and 51 or 58) or {}, 1))
    update.event = message_type == 47 and "active_player" or "remove_player"
  elseif message_type == 53 then
    copy_client(PB.submessage(PB.submessage(message, 57) or {}, 1))
    update.event = "remove_client"
  elseif message_type == 56 then
    local inner = PB.submessage(message, 60)
    local item = PB.submessage(inner or {}, 1)
    if item then
      PB.copy_content_item(item, update, true)
      update.partial = true
    end
    copy_path(PB.submessage(inner or {}, 2))
  elseif message_type == 72 then
    copy_state_like(PB.submessage(message, 75))
    update.event = "client_info"
  end

  update.message_type = message_type
  for _, key in ipairs({ "event", "app_bundle", "app_name", "title", "artist", "album", "playback_state",
      "artwork_url", "duration", "elapsed", "item_id" }) do
    if update[key] ~= nil then return update end
  end
  return nil
end

function PB.uuid(crypto)
  return string.upper(Bytes.uuid(crypto_method(crypto or Crypto, "random_bytes")(16)))
end

function PB.protocol_message(message_type, extension_field, extension_body, crypto, identifier)
  crypto = crypto or Crypto
  local out = {
    PB.field_varint(1, message_type),
    PB.field_varint(4, 0),
    PB.field_string(85, PB.uuid(crypto)),
  }
  if identifier then
    table.insert(out, 2, PB.field_string(2, identifier))
  end
  if extension_field and extension_body then
    out[#out + 1] = PB.field_message(extension_field, extension_body)
  end
  return table.concat(out)
end

function PB.device_info(client_id, crypto, identifier)
  local info = table.concat({
    PB.field_string(1, tostring(client_id or "Control4")),
    PB.field_string(2, "Control4"),
    PB.field_string(3, "iPhone"),
    PB.field_string(4, "20A"),
    PB.field_string(5, "com.apple.TVRemote"),
    PB.field_string(6, "344.28"),
    PB.field_varint(7, 1),
    PB.field_varint(8, 108),
    PB.field_varint(9, 1),
    PB.field_varint(10, 1),
    PB.field_string(12, "com.apple.TVMusic"),
    PB.field_varint(13, 1),
    PB.field_varint(14, 1),
    PB.field_varint(15, 1),
    PB.field_varint(17, 2),
    PB.field_varint(21, 1),
    PB.field_varint(22, 1),
  })
  return PB.protocol_message(15, 20, info, crypto, identifier)
end

function PB.set_connection_state(crypto)
  return PB.protocol_message(38, 42, PB.field_varint(1, 2), crypto)
end

function PB.client_updates_config(crypto, identifier)
  local config = table.concat({
    PB.field_varint(1, 1),
    PB.field_varint(2, 0),
    PB.field_varint(3, 1),
    PB.field_varint(4, 1),
    PB.field_varint(5, 1),
  })
  return PB.protocol_message(16, 21, config, crypto, identifier)
end

function PB.get_keyboard_session(crypto, identifier)
  return PB.protocol_message(24, nil, nil, crypto, identifier)
end

return {
  PB = PB,
}
