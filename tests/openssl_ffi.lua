-- Stands in for lua-openssl under LuaJIT, binding the system libcrypto, so the
-- crypto vectors run on a machine without the module. bn and digest only: the
-- driver's Lua fallbacks cover the rest, and native routes are stubbed in tests.
local ok_ffi, ffi = pcall(require, "ffi")
if not ok_ffi then return nil end

local lib
for _, path in ipairs({ os.getenv("LIBCRYPTO") or "/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib",
    "/usr/local/opt/openssl@3/lib/libcrypto.dylib", "libcrypto.so.3", "libcrypto.so.1.1" }) do
  local ok, loaded = pcall(ffi.load, path)
  if ok then lib = loaded break end
end
if not lib then return nil end

ffi.cdef[[
typedef struct bignum_st BIGNUM;
typedef struct bignum_ctx BN_CTX;
BN_CTX *BN_CTX_new(void);
BIGNUM *BN_new(void);
void BN_free(BIGNUM *);
int BN_set_word(BIGNUM *, unsigned long);
BIGNUM *BN_bin2bn(const unsigned char *, int, BIGNUM *);
int BN_bn2bin(const BIGNUM *, unsigned char *);
int BN_num_bits(const BIGNUM *);
int BN_is_zero(const BIGNUM *);
int BN_is_odd(const BIGNUM *);
int BN_cmp(const BIGNUM *, const BIGNUM *);
int BN_add(BIGNUM *, const BIGNUM *, const BIGNUM *);
int BN_sub(BIGNUM *, const BIGNUM *, const BIGNUM *);
int BN_mul(BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
int BN_div(BIGNUM *, BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
int BN_nnmod(BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
int BN_mod_add(BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
int BN_mod_sub(BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
int BN_mod_mul(BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
int BN_mod_sqr(BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
int BN_mod_exp(BIGNUM *, const BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
BIGNUM *BN_mod_inverse(BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
BIGNUM *BN_mod_sqrt(BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
unsigned char *SHA512(const unsigned char *, size_t, unsigned char *);
]]

local ctx = lib.BN_CTX_new()
local function new() return ffi.gc(lib.BN_new(), lib.BN_free) end
local function op(fn, uses_ctx)
  return function(a, b, c)
    local r = new()
    local done
    if c ~= nil then done = uses_ctx and fn(r, a, b, c, ctx) or not uses_ctx and fn(r, a, b, c)
    elseif uses_ctx then done = fn(r, a, b, ctx)
    else done = fn(r, a, b) end
    -- int results are 1 on success; pointer results are NULL on failure
    if type(done) == "number" and done ~= 1 or type(done) == "cdata" and done == nil then
      error("bignum operation failed")
    end
    return r
  end
end

local bn = {
  add = op(lib.BN_add), sub = op(lib.BN_sub), mul = op(lib.BN_mul, true), mod = op(lib.BN_nnmod, true),
  addmod = op(lib.BN_mod_add, true), submod = op(lib.BN_mod_sub, true), mulmod = op(lib.BN_mod_mul, true),
  sqrmod = op(lib.BN_mod_sqr, true), powmod = op(lib.BN_mod_exp, true),
  invmod = op(lib.BN_mod_inverse, true), sqrtmod = op(lib.BN_mod_sqrt, true),
}
function bn.number(v) local r = new(); lib.BN_set_word(r, v); return r end
function bn.text(s) local r = new(); lib.BN_bin2bn(s, #s, r); return r end
function bn.totext(v)
  local n = math.floor((lib.BN_num_bits(v) + 7) / 8)
  local buffer = ffi.new("unsigned char[?]", n + 1)
  lib.BN_bn2bin(v, buffer)
  return ffi.string(buffer, n)
end
function bn.div(a, b)
  local quotient, rest = new(), new()
  assert(lib.BN_div(quotient, rest, a, b, ctx) == 1, "bignum division failed")
  return quotient
end
function bn.iszero(v) return lib.BN_is_zero(v) == 1 end
function bn.isodd(v) return lib.BN_is_odd(v) == 1 end
function bn.compare(a, b) return lib.BN_cmp(a, b) end

local digest = {}
function digest.new(name)
  assert(name == "sha512", "only sha512 is bound")
  local parts = {}
  return {
    update = function(_, data) parts[#parts + 1] = data end,
    final = function()
      local data, out = table.concat(parts), ffi.new("unsigned char[64]")
      lib.SHA512(data, #data, out)
      return ffi.string(out, 64)
    end,
  }
end

return { bn = bn, digest = digest }
