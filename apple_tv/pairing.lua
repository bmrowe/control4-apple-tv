-- Pair-Verify and Pair-Setup.

local shared = require("apple_tv.shared")
local Log, Bytes = shared.Log, shared.Bytes
local codecs = require("apple_tv.codecs")
local TLV8, CompanionFrame, OPACK = codecs.TLV8, codecs.CompanionFrame, codecs.OPACK
local SRP = require("apple_tv.primitives").SRP
local crypto = require("apple_tv.crypto")
local Crypto, crypto_method = crypto.Crypto, crypto.crypto_method
local Credentials = require("apple_tv.storage").Credentials

local PairVerify = {
  SALT = "",
  OUTPUT_INFO = "ClientEncrypt-main",
  INPUT_INFO = "ServerEncrypt-main",
}

function PairVerify.encode_start(public_key)
  local pairing_data = TLV8.encode_ordered({
    { 6, string.char(0x01) },
    { 3, public_key },
  })
  local payload = OPACK.encode(OPACK.dict({
    { "_pd", OPACK.bytes(pairing_data) },
    { "_auTy", 4 },
  }))
  return CompanionFrame.encode(CompanionFrame.PV_START, payload)
end

function PairVerify.encode_next(encrypted_data)
  local pairing_data = TLV8.encode_ordered({
    { 6, string.char(0x03) },
    { 5, encrypted_data },
  })
  local payload = OPACK.encode(OPACK.dict({
    { "_pd", OPACK.bytes(pairing_data) },
  }))
  return CompanionFrame.encode(CompanionFrame.PV_NEXT, payload)
end

function PairVerify.encode_hap_start(public_key)
  return TLV8.encode_ordered({
    { 6, string.char(0x01) },
    { 3, public_key },
  })
end

function PairVerify.encode_hap_next(encrypted_data)
  return TLV8.encode_ordered({
    { 6, string.char(0x03) },
    { 5, encrypted_data },
  })
end

local HAP_PAIRING_ERROR_NAMES = {
  [1] = "Unknown",
  [2] = "Authentication",
  [3] = "BackOff",
  [4] = "MaxPeers",
  [5] = "MaxTries",
  [6] = "Unavailable",
  [7] = "Busy",
}

local function hap_pairing_error(tlv, context)
  local raw_error = tlv[7]
  if not raw_error then return nil end
  local error_code = Bytes.read_uint_le(raw_error)
  local error_name = HAP_PAIRING_ERROR_NAMES[error_code] or "Unknown"
  local parts = {
    tostring(context or "AirPlay Pair-Verify") .. " error " .. tostring(error_code) ..
      " (" .. error_name .. ")",
  }
  if tlv[6] then
    parts[#parts + 1] = "state=M" .. tostring(Bytes.read_uint_le(tlv[6]))
  end
  if tlv[8] then
    parts[#parts + 1] = "backoff=" .. tostring(Bytes.read_uint_le(tlv[8])) .. "s"
  end
  return table.concat(parts, ", ")
end

function PairVerify.decode_hap_response(payload, context)
  local ok, tlv_or_err = pcall(TLV8.decode, payload)
  if not ok then
    Log.error("AirPlay Pair-Verify TLV decode failed: len=" .. tostring(#(payload or "")) ..
      " head=" .. Bytes.hex((payload or ""):sub(1, 32)))
    error(tlv_or_err, 2)
  end
  local tlv = tlv_or_err
  local pairing_error = hap_pairing_error(tlv, context)
  assert(not pairing_error, "Apple TV returned " .. tostring(pairing_error))
  return tlv
end

function PairVerify.decode_pairing_data(payload, context)
  local message = OPACK.decode(payload)
  assert(type(message) == "table" and message._pd and message._pd.__opack_type == "bytes",
    "no pairing data in Companion auth message")
  local ok, tlv_or_err = pcall(TLV8.decode, message._pd.data)
  if not ok then
    Log.error("Pair-Verify pairing data TLV decode failed: len=" .. tostring(#message._pd.data) ..
      " head=" .. Bytes.hex(message._pd.data:sub(1, 32)) ..
      " tail=" .. Bytes.hex(message._pd.data:sub(math.max(1, #message._pd.data - 31))))
    error(tlv_or_err, 2)
  end
  local tlv = tlv_or_err
  local pairing_error = hap_pairing_error(tlv, context or "Companion pairing")
  assert(not pairing_error, "Apple TV returned " .. tostring(pairing_error))
  return tlv, message
end

-- The HAP error in a Companion auth frame, or nil. An M4 may carry no pairing data.
function PairVerify.error_code(payload)
  local ok, code = pcall(function()
    local raw = TLV8.decode(OPACK.decode(payload)._pd.data)[7]
    return raw and Bytes.read_uint_le(raw)
  end)
  return ok and code or nil
end

function PairVerify.new(credentials, crypto)
  return setmetatable({
    credentials = credentials,
    crypto = crypto or Crypto,
    keypair = nil,
    shared_secret = nil,
    output_key = nil,
    input_key = nil,
  }, { __index = PairVerify })
end

function PairVerify:start()
  local keypair = crypto_method(self.crypto, "generate_x25519_keypair")()
  assert(type(keypair) == "table" and type(keypair.public_key) == "string", "invalid X25519 keypair")
  self.keypair = keypair
  return PairVerify.encode_start(keypair.public_key)
end

function PairVerify:start_hap()
  local keypair = crypto_method(self.crypto, "generate_x25519_keypair")()
  assert(type(keypair) == "table" and type(keypair.public_key) == "string", "invalid X25519 keypair")
  self.keypair = keypair
  return PairVerify.encode_hap_start(keypair.public_key)
end

function PairVerify:finish_hap(response_body, output_info, input_info)
  assert(self.keypair, "pair verify has not started")
  local tlv = PairVerify.decode_hap_response(response_body)
  local server_public_key = tlv[3]
  local encrypted_data = tlv[5]
  assert(server_public_key and encrypted_data, "AirPlay Pair-Verify response missing public key or encrypted data")

  local encrypted_response, shared_secret = crypto_method(self.crypto, "pair_verify_response")(
    self.credentials,
    self.keypair.private_key,
    self.keypair.public_key,
    server_public_key,
    encrypted_data
  )

  self.shared_secret = shared_secret
  self.output_key = crypto_method(self.crypto, "hkdf_sha512")(
    "Control-Salt",
    output_info or "Control-Write-Encryption-Key",
    shared_secret
  )
  self.input_key = crypto_method(self.crypto, "hkdf_sha512")(
    "Control-Salt",
    input_info or "Control-Read-Encryption-Key",
    shared_secret
  )

  return PairVerify.encode_hap_next(encrypted_response), {
    output_key = self.output_key,
    input_key = self.input_key,
  }
end

function PairVerify:finish(response_frame)
  assert(self.keypair, "pair verify has not started")
  local frame = response_frame
  if type(response_frame) == "string" then
    frame = CompanionFrame.try_decode(response_frame)
  end
  assert(frame and frame.frame_type == CompanionFrame.PV_NEXT, "expected Pair-Verify next frame")

  local tlv = PairVerify.decode_pairing_data(frame.payload, "Companion Pair-Verify M2")
  local server_public_key = tlv[3]
  local encrypted_data = tlv[5]
  assert(server_public_key and encrypted_data, "Pair-Verify response missing public key or encrypted data")

  local encrypted_response, shared_secret = crypto_method(self.crypto, "pair_verify_response")(
    self.credentials,
    self.keypair.private_key,
    self.keypair.public_key,
    server_public_key,
    encrypted_data
  )

  self.shared_secret = shared_secret
  self.output_key = crypto_method(self.crypto, "hkdf_sha512")(PairVerify.SALT, PairVerify.OUTPUT_INFO, shared_secret)
  self.input_key = crypto_method(self.crypto, "hkdf_sha512")(PairVerify.SALT, PairVerify.INPUT_INFO, shared_secret)

  return PairVerify.encode_next(encrypted_response), {
    output_key = self.output_key,
    input_key = self.input_key,
  }
end

-- PairSetup: Companion Pair-Setup M1-M6 state machine (SRP-6a / HAP).
-- Depends on the SRP module above.
local PairSetup = {}

function PairSetup.new(crypto)
  return setmetatable({
    crypto = crypto or Crypto,
    auth_private = nil,  -- Ed25519 32-byte private key for this session
    auth_public = nil,   -- Ed25519 32-byte public key
    pairing_id = nil,    -- UUID string (36 chars)
    a_bytes = nil,       -- SRP client private (32 bytes random)
    A_bytes = nil,       -- SRP client public (384 bytes, g^a mod N)
    K = nil,             -- SHA-512(S): SRP session key
    session_key = nil,   -- HKDF key for ChaCha20 encryption in M5/M6
    _M1 = nil,           -- client proof
    _salt = nil,
    _B_bytes = nil,
    state = "IDLE",
  }, { __index = PairSetup })
end

function PairSetup:start()
  Log.debug("Pair-Setup M1 start: generating controller Ed25519 key and pairing id")
  local keypair = crypto_method(self.crypto, "generate_ed25519_keypair")()
  self.auth_private = keypair.private_key
  self.auth_public = keypair.public_key
  self.pairing_id = Bytes.uuid(crypto_method(self.crypto, "random_bytes")(16))
  local pairing_data = TLV8.encode_ordered({
    { 0, string.char(0x00) },  -- Method = 0 (Pair-Setup)
    { 6, string.char(0x01) },  -- SeqNo = M1
  })
  local payload = OPACK.encode(OPACK.dict({
    { "_pd", OPACK.bytes(pairing_data) },
    { "_pwTy", 1 },
  }))
  self.state = "M1_SENT"
  Log.debug("Pair-Setup M1 sent: public_key_len=" .. tostring(#self.auth_public) ..
    " pairing_id=" .. tostring(self.pairing_id))
  return CompanionFrame.encode(CompanionFrame.PS_START, payload)
end


function PairSetup:handle_m2(frame)
  Log.debug("Pair-Setup M2 received: frame_type=" .. CompanionFrame.name(frame.frame_type) ..
    " payload_len=" .. tostring(#(frame.payload or "")))
  assert(self.state == "M1_SENT", "unexpected M2 in state " .. self.state)
  local tlv = PairVerify.decode_pairing_data(frame.payload, "Companion Pair-Setup M2")
  local salt = tlv[2]
  local B_bytes = tlv[3]
  assert(salt and #salt == 16, "SRP salt must be 16 bytes, got " .. tostring(salt and #salt))
  assert(B_bytes and #B_bytes == 384, "SRP server public key must be 384 bytes")
  self._salt = salt
  self._B_bytes = B_bytes
  self.state = "M2_RECEIVED"
  Log.debug("Pair-Setup M2 parsed: salt_len=" .. tostring(#salt) ..
    " server_public_len=" .. tostring(#B_bytes))
  return salt, B_bytes
end


function PairSetup:compute_m3(pin)
  Log.debug("Pair-Setup M3 compute started: deriving SRP proof from PIN")
  assert(self.state == "M2_RECEIVED", "must receive M2 before computing M3")
  self.a_bytes = crypto_method(self.crypto, "random_bytes")(32)
  Log.debug("Pair-Setup M3 progress: random SRP secret generated")
  local ok, err = pcall(function()
    self.A_bytes = SRP.compute_A(self.a_bytes)
    Log.debug("Pair-Setup M3 progress: SRP public key computed")
    local x = SRP.compute_x(self._salt, pin)
    Log.debug("Pair-Setup M3 progress: SRP x computed")
    local u = SRP.compute_u(self.A_bytes, self._B_bytes)
    Log.debug("Pair-Setup M3 progress: SRP u computed")
    self.K = SRP.compute_session_key(self._B_bytes, self.a_bytes, x, u)
    Log.debug("Pair-Setup M3 progress: SRP session key computed")
  end)
  if not ok then
    error(err, 2)
  end
  self._M1 = SRP.compute_M1(self.A_bytes, self._B_bytes, self.K, self._salt)
  Log.debug("Pair-Setup M3 progress: SRP client proof computed")
  local pairing_data = TLV8.encode_ordered({
    { 6, string.char(0x03) },  -- SeqNo = M3
    { 3, self.A_bytes },       -- PublicKey = A (384 bytes)
    { 4, self._M1 },           -- Proof = M1 (64 bytes)
  })
  local payload = OPACK.encode(OPACK.dict({
    { "_pd", OPACK.bytes(pairing_data) },
    { "_pwTy", 1 },
  }))
  self.state = "M3_SENT"
  Log.debug("Pair-Setup M3 sent: client_public_len=" .. tostring(#self.A_bytes) ..
    " proof_len=" .. tostring(#self._M1))
  return CompanionFrame.encode(CompanionFrame.PS_NEXT, payload)
end


function PairSetup:handle_m4(frame)
  Log.debug("Pair-Setup M4 received: frame_type=" .. CompanionFrame.name(frame.frame_type) ..
    " payload_len=" .. tostring(#(frame.payload or "")))
  assert(self.state == "M3_SENT", "unexpected M4 in state " .. self.state)
  local tlv = PairVerify.decode_pairing_data(frame.payload, "Companion Pair-Setup M4")
  local atv_M2 = tlv[4]
  assert(atv_M2 and #atv_M2 == 64, "server M4 proof must be 64 bytes")
  Log.debug("Pair-Setup M4 progress: verifying server proof")
  assert(SRP.verify_M2(self.A_bytes, self._M1, self.K, atv_M2), "SRP M2 proof verification failed")
  Log.debug("Pair-Setup M4 progress: server proof verified")
  self.session_key = crypto_method(self.crypto, "hkdf_sha512")(
    "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info", self.K)
  self.state = "M4_VERIFIED"
  Log.debug("Pair-Setup M4 verified: encryption key derived")
end


function PairSetup:compute_m5()
  Log.debug("Pair-Setup M5 compute started: signing controller identity")
  assert(self.state == "M4_VERIFIED", "must verify M4 before computing M5")
  local encrypted = self:_compute_m5_encrypted()
  Log.debug("Pair-Setup M5 progress: identity signed and encrypted")
  local pairing_data = TLV8.encode_ordered({
    { 6, string.char(0x05) },  -- SeqNo = M5
    { 5, encrypted },          -- EncryptedData
  })
  local payload = OPACK.encode(OPACK.dict({
    { "_pd", OPACK.bytes(pairing_data) },
    { "_pwTy", 1 },
  }))
  self.state = "M5_SENT"
  Log.debug("Pair-Setup M5 sent: encrypted_len=" .. tostring(#encrypted))
  return CompanionFrame.encode(CompanionFrame.PS_NEXT, payload)
end

function PairSetup:_compute_m5_encrypted()
  local ios_device_x = crypto_method(self.crypto, "hkdf_sha512")(
    "Pair-Setup-Controller-Sign-Salt", "Pair-Setup-Controller-Sign-Info", self.K)
  local device_info = ios_device_x .. self.pairing_id .. self.auth_public
  local signature = crypto_method(self.crypto, "ed25519_sign")(self.auth_private, device_info)
  local inner_tlv = TLV8.encode_ordered({
    { 1, self.pairing_id },
    { 3, self.auth_public },
    { 10, signature },
  })
  local nonce = string.rep("\0", 4) .. "PS-Msg05"  -- 12-byte nonce for ChaCha20
  return crypto_method(self.crypto, "encrypt")(self.session_key, inner_tlv, "", nonce)
end


function PairSetup:handle_m6(frame)
  Log.debug("Pair-Setup M6 received: frame_type=" .. CompanionFrame.name(frame.frame_type) ..
    " payload_len=" .. tostring(#(frame.payload or "")))
  assert(self.state == "M5_SENT", "unexpected M6 in state " .. self.state)
  local tlv = PairVerify.decode_pairing_data(frame.payload, "Companion Pair-Setup M6")
  local encrypted_data = tlv[5]
  assert(encrypted_data, "server M6 encrypted data missing")
  Log.debug("Pair-Setup M6 progress: encrypted_len=" .. tostring(#encrypted_data) .. ", decrypting")
  local nonce = string.rep("\0", 4) .. "PS-Msg06"
  local decrypted = crypto_method(self.crypto, "decrypt")(self.session_key, encrypted_data, "", nonce)
  assert(decrypted, "M6 decrypt failed")
  Log.debug("Pair-Setup M6 progress: decrypted_len=" .. tostring(#decrypted))
  local inner = TLV8.decode(decrypted)
  local atv_id = inner[1]
  local atv_ltpk = inner[3]
  assert(atv_id and atv_ltpk, "M6 response missing identifier or public key")
  -- Note: pyatv also leaves atv_signature verification as a TODO
  local credentials_str = table.concat({
    Bytes.hex(atv_ltpk),
    Bytes.hex(self.auth_private),
    Bytes.hex(atv_id),
    Bytes.hex(self.pairing_id),
  }, ":")
  self.state = "PAIRED"
  Log.debug("Pair-Setup M6 parsed: atv_id_len=" .. tostring(#atv_id) ..
    " atv_public_key_len=" .. tostring(#atv_ltpk))
  return Credentials.parse(credentials_str)
end

PairVerify.ERROR_AUTHENTICATION = 2

return {
  PairVerify = PairVerify,
  PairSetup = PairSetup,
}
