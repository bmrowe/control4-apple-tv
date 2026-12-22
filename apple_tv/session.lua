-- Encrypted sessions, and the TCP read loop every client uses.

local shared = require("apple_tv.shared")
local has_c4, Log, Bytes = shared.has_c4, shared.Log, shared.Bytes
local CompanionFrame = require("apple_tv.codecs").CompanionFrame
local crypto = require("apple_tv.crypto")
local Crypto, crypto_method = crypto.Crypto, crypto.crypto_method

local CompanionSession = {}
CompanionSession.AUTH_TAG_LENGTH = 16

function CompanionSession.new(output_key, input_key, crypto)
  return setmetatable({
    output_key = output_key,
    input_key = input_key,
    crypto = crypto or Crypto,
    out_counter = 0,
    in_counter = 0,
  }, { __index = CompanionSession })
end

function CompanionSession:encode_frame(frame_type, payload)
  assert(type(payload) == "string", "payload must be a string")
  if #payload == 0 then
    return CompanionFrame.encode(frame_type, payload)
  end

  local encrypted_length = #payload + CompanionSession.AUTH_TAG_LENGTH
  local header = string.char(frame_type) .. Bytes.u24be(encrypted_length)
  local nonce = Bytes.uint_le(self.out_counter, 12)
  self.out_counter = self.out_counter + 1
  local encrypted = crypto_method(self.crypto, "encrypt")(self.output_key, payload, header, nonce)
  assert(#encrypted == encrypted_length, "encrypted Companion payload length must include auth tag")
  return header .. encrypted
end

function CompanionSession:try_decode(buffer)
  if #buffer < 4 then
    return nil, buffer
  end

  local frame_type = buffer:byte(1)
  local encrypted_length = Bytes.read_u24be(buffer, 2)
  local frame_end = 4 + encrypted_length
  if #buffer < frame_end then
    return nil, buffer
  end

  local header = buffer:sub(1, 4)
  local payload = buffer:sub(5, frame_end)
  if #payload > 0 then
    local nonce = Bytes.uint_le(self.in_counter, 12)
    self.in_counter = self.in_counter + 1
    payload = crypto_method(self.crypto, "decrypt")(self.input_key, payload, header, nonce)
  end

  return {
    frame_type = frame_type,
    encrypted_length = encrypted_length,
    payload = payload,
    length = #payload,
  }, buffer:sub(frame_end + 1)
end

local function enforce_buffer_limit(owner, field, max_bytes, label)
  local value = owner[field] or ""
  if max_bytes and max_bytes > 0 and #value > max_bytes then
    owner[field] = ""
    error(tostring(label or field) .. " exceeded " .. tostring(max_bytes) .. " bytes")
  end
  return value
end

local TCP = {}

-- One read loop for every client. on.connected and on.read may raise; on.failed
-- gets a read error, on.disconnected and on.error get the code and message.
function TCP.connect(owner, label, on)
  assert(has_c4() and C4.CreateTCPClient, "Control4 TCP client is not available")
  Log.debug(label .. " TCP connect requested: host=" .. tostring(owner.host) .. " port=" .. tostring(owner.port))
  -- A socket that was replaced can still report its own end.
  local attempt = {}
  owner.tcp_attempt = attempt
  local function current() return owner.tcp_attempt == attempt end

  local client = C4:CreateTCPClient()
  client = client
    :OnConnect(function(tcp_client)
      if not current() then return end
      Log.debug(label .. " TCP connected")
      on.connected(tcp_client)
      tcp_client:ReadUpTo(4096)
    end)
    :OnRead(function(tcp_client, data)
      if not current() then return end
      data = data or ""
      if Log.is_debug() then Log.debug(label .. " TCP read: bytes=" .. #data) end
      local ok, err = pcall(on.read, data)
      if not ok then
        Log.error(label .. " receive failed: " .. tostring(err))
        on.failed(err)
        return
      end
      tcp_client:ReadUpTo(4096)
    end)
    :OnDisconnect(function(_, err_code, err_msg)
      if not current() then return end
      Log.debug(label .. " TCP disconnected: code=" .. tostring(err_code) .. " message=" .. tostring(err_msg))
      owner.transport = nil
      on.disconnected(err_code, err_msg)
    end)
    :OnError(function(_, err_code, err_msg)
      if not current() then return end
      owner.transport = nil
      on.error(err_code, err_msg)
    end)
    :Connect(owner.host, owner.port)
  owner.transport = client
  return owner
end

function TCP.close(owner)
  local transport = owner.transport
  owner.transport = nil
  local close = transport and (transport.Close or transport.close)
  if close then close(transport) end
end

local HAPSession = {}
HAPSession.FRAME_LENGTH = 1024
HAPSession.AUTH_TAG_LENGTH = 16
HAPSession.MAX_ENCRYPTED_BUFFER_BYTES = 65536

function HAPSession.new(output_key, input_key, crypto)
  return setmetatable({
    output_key = output_key,
    input_key = input_key,
    crypto = crypto or Crypto,
    out_counter = 0,
    in_counter = 0,
    encrypted_buffer = "",
  }, { __index = HAPSession })
end

function HAPSession:nonce(counter)
  return string.rep("\0", 4) .. Bytes.uint_le(counter, 8)
end

function HAPSession:encrypt(data)
  assert(type(data) == "string", "HAP plaintext must be a string")
  local out = {}
  local index = 1
  while index <= #data do
    local frame = data:sub(index, index + HAPSession.FRAME_LENGTH - 1)
    index = index + HAPSession.FRAME_LENGTH
    local length = Bytes.uint_le(#frame, 2)
    local nonce = self:nonce(self.out_counter)
    self.out_counter = self.out_counter + 1
    out[#out + 1] = length .. crypto_method(self.crypto, "encrypt")(self.output_key, frame, length, nonce)
  end
  return table.concat(out)
end

function HAPSession:decrypt(data)
  assert(type(data) == "string", "HAP ciphertext must be a string")
  self.encrypted_buffer = self.encrypted_buffer .. data
  enforce_buffer_limit(self, "encrypted_buffer", HAPSession.MAX_ENCRYPTED_BUFFER_BYTES, "HAP encrypted buffer")
  local out = {}

  while #self.encrypted_buffer >= 2 do
    local length = Bytes.read_u16le(self.encrypted_buffer, 1)
    local frame_end = 2 + length + HAPSession.AUTH_TAG_LENGTH
    if #self.encrypted_buffer < frame_end then
      break
    end

    local aad = self.encrypted_buffer:sub(1, 2)
    local encrypted = self.encrypted_buffer:sub(3, frame_end)
    local nonce = self:nonce(self.in_counter)
    self.in_counter = self.in_counter + 1
    out[#out + 1] = crypto_method(self.crypto, "decrypt")(self.input_key, encrypted, aad, nonce)
    self.encrypted_buffer = self.encrypted_buffer:sub(frame_end + 1)
  end

  return table.concat(out)
end

return {
  CompanionSession = CompanionSession,
  enforce_buffer_limit = enforce_buffer_limit,
  TCP = TCP,
  HAPSession = HAPSession,
}
