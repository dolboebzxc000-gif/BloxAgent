// BloxAgent payload - Roblox/Luau executor.
//
// Nothing here invents addresses: every call target comes from the offsets
// file scanned inside the game module, and every pointer is validated with
// VirtualQuery before it is dereferenced.
#include "agent.h"

#include <tlhelp32.h>

#define FN_COUNT 11

struct ModuleInfo {
  bool found;
  u64 base;
  u64 size;
  char name[BLOX_NAME_MAX];
  char path[520];
};

struct PatternDef {
  char name[BLOX_NAME_MAX];
  char pat[BLOX_PATTERN_MAX];
  int offset;
  bool required;
  u8 bytes[BLOX_PATTERN_MAX];
  u8 mask[BLOX_PATTERN_MAX];
  int len;
  bool compiled;
  int hits;
  u64 addr;
};

static const char* const kFnNames[FN_COUNT] = {
  "luau_load", "lua_newthread", "lua_pcall", "lua_getglobal", "lua_setglobal",
  "lua_pushcclosure", "lua_tolstring", "lua_gettop", "lua_settop", "luaD_rawrunprotected",
  "luaD_call"
};

enum { IDX_LOAD = 0, IDX_NEWTHREAD = 1, IDX_PCALL = 2, IDX_GETGLOBAL = 3, IDX_SETGLOBAL = 4,
       IDX_PUSHCCLOSURE = 5, IDX_TOLSTRING = 6, IDX_GETTOP = 7, IDX_SETTOP = 8,
       IDX_RAWRUN = 9, IDX_DCALL = 10 };

static PatternDef g_pat[BLOX_MAX_PATTERNS];
static int g_patCount;
static bool g_cfgLoaded;
static wchar_t g_cfgPathW[1024];
static char g_cfgPathU[2048];
static char g_gameModule[BLOX_NAME_MAX];
static bool g_hasLuaRva;
static u64 g_luaRva;
static ModuleInfo g_game;
static u64 g_fn[FN_COUNT];
static int g_fnHits[FN_COUNT];
static bool g_scanned;
static bool g_ready;
static char g_reason[64] = "not_scanned";
static u64 g_luaState;
static bool g_hooksInstalled;

// lua_State fields. Defaults are the values measured on
// version-2c6fd5e09aaf4cfa (docs/OFFSETS.md 8.3); state_offsets overrides them.
static u32 g_offGlobal = 0x68;
static u32 g_offCi = 0x58;
static u32 g_offBase = 0x78;
static u32 g_offTop = 0x80;
static u32 g_offStackLast = 0x60;  // measured in lua_checkstack, docs/OFFSETS.md 9.1
static u32 g_offMainThread = 0;  // inside global_State
static bool g_mainThreadKnown;

// Addresses that static analysis of this exact build already confirmed. They
// come from the "rva" table of the offsets file and beat any signature: a
// signature is a guess until it hits, an RVA is a fact until the build changes.
static u64 g_rvaFn[FN_COUNT];
static int g_rvaUsed;

// luau_load candidates recovered from the call graph (see DiscoverLoad).
// luaD_protectedparser is the only caller of luaD_rawrunprotected that passes
// the parser entry point in RDX as a RIP-relative lea, and luau_load is the
// only caller of luaD_protectedparser, so two hops give the loader without a
// signature of its own.
#define LOAD_CAND_MAX 8
static u64 g_loadCand[LOAD_CAND_MAX];
static int g_loadCandCount;
static int g_xrefCalls;
static bool g_loadProbe;

// Hyperion opens and closes pages while the client runs, so one scan pass can
// miss a signature that is decryptable a few milliseconds later.
#define SCAN_PASSES 5
#define SCAN_PASS_MS 150
#define STATE_SCAN_BUDGET_MS 600
#define STATE_SCAN_TTL_MS 3000

static int g_passCount;
static u64 g_stateCandidates;
static u64 g_stateScanMs;
static u64 g_stateScanMb;
static const char* g_stateSource = "";
static char g_stateReason[64];
static u64 g_stateSearchTick;
static u64 g_stateSearchBase;
static bool g_stateSearchFound;

// ---------------------------------------------------------------- modules
static HANDLE SnapModules(DWORD pid) {
  for (int i = 0; i < 5; i++) {
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (h != INVALID_HANDLE_VALUE) return h;
    if (GetLastError() != ERROR_BAD_LENGTH) break;
    Sleep(10);
  }
  return INVALID_HANDLE_VALUE;
}

static bool GetModuleByName(const char* name, ModuleInfo* out) {
  pmemset(out, 0, sizeof(*out));
  if (!name || !name[0]) return false;
  HANDLE h = SnapModules(GetCurrentProcessId());
  if (h == INVALID_HANDLE_VALUE) return false;
  MODULEENTRY32W me;
  pmemset(&me, 0, sizeof(me));
  me.dwSize = sizeof(me);
  bool ok = false;
  if (Module32FirstW(h, &me)) {
    do {
      char nm[256];
      if (!w2u8(me.szModule, nm, sizeof(nm))) continue;
      if (!pstreqi(nm, name)) continue;
      out->found = true;
      out->base = (u64)(uintptr_t)me.modBaseAddr;
      out->size = (u64)me.modBaseSize;
      pstrcopy(out->name, sizeof(out->name), nm);
      w2u8(me.szExePath, out->path, sizeof(out->path));
      ok = true;
      break;
    } while (Module32NextW(h, &me));
  }
  CloseHandle(h);
  return ok;
}

void modules_dump(OutBuf* b) {
  HANDLE h = SnapModules(GetCurrentProcessId());
  out_lit(b, "[");
  bool first = true;
  if (h != INVALID_HANDLE_VALUE) {
    MODULEENTRY32W me;
    pmemset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);
    if (Module32FirstW(h, &me)) {
      do {
        char nm[256];
        if (!w2u8(me.szModule, nm, sizeof(nm))) continue;
        if (!first) out_lit(b, ",");
        first = false;
        out_lit(b, "{\"name\":");
        out_cstr(b, nm);
        out_lit(b, ",\"base\":");
        out_qhex(b, (u64)(uintptr_t)me.modBaseAddr);
        out_lit(b, ",\"size\":");
        out_qhex(b, (u64)me.modBaseSize);
        out_lit(b, "}");
      } while (Module32NextW(h, &me));
    }
    CloseHandle(h);
  }
  out_lit(b, "]");
}

// ---------------------------------------------------------------- file io
static void wcat(wchar_t* dst, u32 cap, const wchar_t* src) {
  u32 n = 0;
  while (dst[n] && n + 1 < cap) n++;
  u32 i = 0;
  while (src[i] && n + 1 < cap) dst[n++] = src[i++];
  dst[n] = 0;
}

static bool GetSelfPath(wchar_t* out, u32 cap) {
  out[0] = 0;
  HMODULE hm = 0;
  if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                         (LPCWSTR)(const void*)&g_agent, &hm) && hm) {
    if (GetModuleFileNameW(hm, out, cap) > 0) return true;
  }
  if (g_agent.hSelf) {
    if (GetModuleFileNameW(g_agent.hSelf, out, cap) > 0) return true;
  }
  out[0] = 0;
  return false;
}

static void StripFileName(wchar_t* path) {
  int last = -1;
  for (int i = 0; path[i]; i++) if (path[i] == L'\\' || path[i] == L'/') last = i;
  if (last > 0) path[last] = 0;
}

static char* ReadFileBytes(const wchar_t* path, u32* outLen) {
  *outLen = 0;
  HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) return 0;
  LARGE_INTEGER sz;
  sz.QuadPart = 0;
  if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (4 * 1024 * 1024)) {
    CloseHandle(h);
    return 0;
  }
  u32 len = (u32)sz.QuadPart;
  char* buf = (char*)palloc(len + 1);
  if (!buf) { CloseHandle(h); return 0; }
  DWORD got = 0;
  BOOL ok = ReadFile(h, buf, len, &got, NULL);
  CloseHandle(h);
  if (!ok || got != len) { pfree(buf); return 0; }
  buf[len] = 0;
  *outLen = len;
  return buf;
}

// ---------------------------------------------------------------- offsets
static int HexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static bool ParseHexU64(const char* s, u32 n, u64* out) {
  u64 v = 0;
  u32 i = 0;
  if (n >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) i = 2;
  if (i >= n) return false;
  for (; i < n; i++) {
    int d = HexNibble(s[i]);
    if (d < 0) return false;
    v = (v << 4) | (u64)d;
  }
  *out = v;
  return true;
}

// Accepts JSON numbers and "0x..." strings: the offsets file uses strings so
// that 0x68 can never be read as 68 by eye or by a lenient parser.
static bool JsonAddr(const JsonNode* n, u64* out) {
  if (!n || !out) return false;
  if (n->type == JT_NUM) {
    if (n->ival < 0) return false;
    *out = (u64)n->ival;
    return true;
  }
  if (n->type == JT_STR) return ParseHexU64(n->sval, n->slen, out);
  return false;
}

static bool CompilePattern(PatternDef* d) {
  const char* s = d->pat;
  int len = 0;
  u32 i = 0;
  while (s[i] && len < BLOX_PATTERN_MAX) {
    while (s[i] == ' ' || s[i] == '\t') i++;
    if (!s[i]) break;
    if (s[i] == '?') {
      d->bytes[len] = 0;
      d->mask[len] = 0;
      len++;
      i++;
      if (s[i] == '?') i++;
      continue;
    }
    int h1 = HexNibble(s[i]);
    int h2 = HexNibble(s[i + 1]);
    if (h1 < 0 || h2 < 0) return false;
    d->bytes[len] = (u8)((h1 << 4) | h2);
    d->mask[len] = 0xFF;
    len++;
    i += 2;
  }
  d->len = len;
  d->compiled = len > 0;
  return d->compiled;
}

static int FnSlotByName(const char* name);
static int FnSlotByNameN(const char* name, u32 n);

static bool ParseConfig(const char* text, u32 len) {
  for (int i = 0; i < FN_COUNT; i++) g_rvaFn[i] = 0;
  g_loadProbe = false;
  JsonArena a;
  json_arena_init(&a);
  JsonNode* root = json_parse(text, len, &a);
  bool ok = false;
  if (root && root->type == JT_OBJ) {
    u32 glen = 0;
    const char* gs = json_str(json_get(root, "game_module"), &glen);
    if (gs && glen) {
      u32 c = glen < BLOX_NAME_MAX - 1 ? glen : BLOX_NAME_MAX - 1;
      pmemcpy(g_gameModule, gs, c);
      g_gameModule[c] = 0;
    }
    g_patCount = 0;
    const JsonNode* pats = json_get(root, "patterns");
    if (pats && pats->type == JT_ARR) {
      for (const JsonNode* p = pats->child; p && g_patCount < BLOX_MAX_PATTERNS; p = p->next) {
        if (p->type != JT_OBJ) continue;
        u32 nlen = 0;
        u32 plen = 0;
        const char* nm = json_str(json_get(p, "name"), &nlen);
        const char* pt = json_str(json_get(p, "pattern"), &plen);
        if (!nm || !nlen || !pt || !plen) continue;
        PatternDef* d = &g_pat[g_patCount];
        pmemset(d, 0, sizeof(*d));
        u32 nc = nlen < BLOX_NAME_MAX - 1 ? nlen : BLOX_NAME_MAX - 1;
        pmemcpy(d->name, nm, nc);
        d->name[nc] = 0;
        u32 pc = plen < BLOX_PATTERN_MAX - 1 ? plen : BLOX_PATTERN_MAX - 1;
        pmemcpy(d->pat, pt, pc);
        d->pat[pc] = 0;
        d->offset = (int)json_int(json_get(p, "offset"), 0);
        const JsonNode* req = json_get(p, "required");
        d->required = req ? json_bool(req, true) : true;
        CompilePattern(d);
        g_patCount++;
      }
    }
    const JsonNode* glob = json_get(root, "globals");
    if (glob && glob->type == JT_OBJ) {
      const JsonNode* rv = json_get(glob, "lua_state_rva");
      if (rv) {
        if (rv->type == JT_NUM) {
          g_luaRva = (u64)rv->ival;
          g_hasLuaRva = true;
        } else if (rv->type == JT_STR) {
          u64 v = 0;
          if (ParseHexU64(rv->sval, rv->slen, &v)) {
            g_luaRva = v;
            g_hasLuaRva = true;
          }
        }
      }
    }
    // state_offsets: field biases inside lua_State (and mainthread inside
    // global_State). Everything here is optional; the defaults above are the
    // live-build facts, so an old offsets file keeps working unchanged.
    const JsonNode* so = json_get(root, "state_offsets");
    u64 v = 0;
    if (so && so->type == JT_OBJ) {
      if (JsonAddr(json_get(so, "global"), &v) && v <= 0x1000) g_offGlobal = (u32)v;
      if (JsonAddr(json_get(so, "ci"), &v) && v <= 0x1000) g_offCi = (u32)v;
      if (JsonAddr(json_get(so, "base"), &v) && v <= 0x1000) g_offBase = (u32)v;
      if (JsonAddr(json_get(so, "top"), &v) && v <= 0x1000) g_offTop = (u32)v;
      if (JsonAddr(json_get(so, "stack_last"), &v) && v <= 0x1000) g_offStackLast = (u32)v;
      if (JsonAddr(json_get(so, "mainthread"), &v) && v <= 0x1000) {
        g_offMainThread = (u32)v;
        g_mainThreadKnown = true;
      }
    }
    // "rva": {"luau_load": "0x...", ...} - addresses measured in this build.
    // Anything listed here is used before the signature pass and is checked for
    // readability, so a stale table degrades to "signatures only", not to a jump
    // into a hole.
    const JsonNode* rvTbl = json_get(root, "rva");
    if (rvTbl && rvTbl->type == JT_OBJ) {
      for (const JsonNode* p = rvTbl->child; p; p = p->next) {
        if (!p->key || !p->klen) continue;
        int slot = FnSlotByNameN(p->key, p->klen);
        if (slot < 0) continue;
        u64 a = 0;
        if (!JsonAddr(p, &a) || !a) continue;
        g_rvaFn[slot] = a;
      }
    }
    if (JsonAddr(json_get(root, "load_probe"), &v) && v == 1) g_loadProbe = true;
    // mainthread_off next to lua_state_rva is accepted too: people keep writing
    // it as a lua_State field when it is really global_State's first member.
    if (!g_mainThreadKnown && glob && glob->type == JT_OBJ) {
      if (JsonAddr(json_get(glob, "mainthread_off"), &v) && v <= 0x1000) {
        g_offMainThread = (u32)v;
        g_mainThreadKnown = true;
      }
    }
    ok = true;
  }
  json_arena_free(&a);
  return ok;
}

// Buffers live in .bss on purpose: keeping this frame under 4 KiB avoids a
// dependency on __chkstk, which a CRT-less image does not have.
static wchar_t s_cand[4][1024];
static wchar_t s_lad[1024];
static wchar_t s_self[1024];
static wchar_t s_env[1024];

// force=true re-reads the file from disk: offsets usually land next to the DLL
// after the agent is already injected, and diagnose has to see them.
static void LoadOffsets(bool force) {
  if (g_cfgLoaded && !force) return;
  if (force) {
    g_cfgLoaded = false;
    g_patCount = 0;
    g_cfgPathU[0] = 0;
    g_gameModule[0] = 0;
    g_hasLuaRva = false;
    g_luaRva = 0;
    g_scanned = false;
    g_offGlobal = 0x68;
    g_offCi = 0x58;
    g_offBase = 0x78;
    g_offTop = 0x80;
    g_offStackLast = 0;
    g_offMainThread = 0;
    g_mainThreadKnown = false;
    g_passCount = 0;
    g_luaState = 0;
    g_stateSource = "";
    g_stateReason[0] = 0;
    g_stateCandidates = 0;
    g_stateScanMs = 0;
    g_stateScanMb = 0;
    g_stateSearchFound = false;
    g_stateSearchBase = 0;
    g_stateSearchTick = 0;
  }
  wchar_t (*cand)[1024] = s_cand;
  int nc = 0;
  pmemset(s_cand, 0, sizeof(s_cand));
  pmemset(s_self, 0, sizeof(s_self));
  // Debug override first: lets a test aim the payload at another offsets file
  // without touching the shared %LOCALAPPDATA% config.
  pmemset(s_env, 0, sizeof(s_env));
  DWORD en = GetEnvironmentVariableW(L"BLOXAGENT_OFFSETS", s_env, 1024);
  if (en > 0 && en < 1024) {
    wcat(cand[nc], 1024, s_env);
    nc++;
  }
  DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", s_lad, 1024);
  if (n > 0 && n < 1024) {
    wcat(cand[nc], 1024, s_lad);
    wcat(cand[nc], 1024, L"\\BloxAgent\\offsets.json");
    nc++;
  }
  if (GetSelfPath(s_self, 1024)) {
    StripFileName(s_self);
    if (s_self[0]) {
      wcat(cand[nc], 1024, s_self);
      wcat(cand[nc], 1024, L"\\bloxagent.offsets.json");
      nc++;
      if (nc < 4) {
        wcat(cand[nc], 1024, s_self);
        wcat(cand[nc], 1024, L"\\offsets.json");
        nc++;
      }
    }
  }
  for (int i = 0; i < nc; i++) {
    u32 len = 0;
    char* bytes = ReadFileBytes(cand[i], &len);
    if (!bytes) continue;
    bool ok = ParseConfig(bytes, len);
    pfree(bytes);
    if (!ok) continue;
    pmemcpy(g_cfgPathW, cand[i], sizeof(g_cfgPathW));
    g_cfgPathW[(sizeof(g_cfgPathW) / sizeof(g_cfgPathW[0])) - 1] = 0;
    w2u8(cand[i], g_cfgPathU, sizeof(g_cfgPathU));
    g_cfgLoaded = true;
    return;
  }
}

// ---------------------------------------------------------------- scanning
// A game module is not one contiguous readable blob: guard pages, PAGE_NOACCESS
// reservations and CFG gaps sit inside the reported image size. Touching them
// faults the whole client, so every byte is reached through VirtualQuery first.
static int ScanChunk(const PatternDef* d, u64 base, u64 size, u64* first, int* hits) {
  if (size <= (u64)d->len) return 0;
  const u8* mem = (const u8*)(uintptr_t)base;
  u32 plen = (u32)d->len;
  u64 limit = size - plen;
  bool anchor4 = plen >= 8 && d->mask[0] == 0xFF && d->mask[1] == 0xFF &&
                 d->mask[2] == 0xFF && d->mask[3] == 0xFF;
  u32 anchor = (u32)d->bytes[0] | ((u32)d->bytes[1] << 8) |
               ((u32)d->bytes[2] << 16) | ((u32)d->bytes[3] << 24);
  for (u64 off = 0; off <= limit; off++) {
    if (anchor4) {
      u32 w = *(const u32*)(mem + off);
      if (w != anchor) continue;
    } else if (d->mask[0] && mem[off] != d->bytes[0]) {
      continue;
    }
    u32 k = 1;
    while (k < plen && (!d->mask[k] || mem[off + k] == d->bytes[k])) k++;
    if (k == plen) {
      if (*hits == 0 && first) *first = base + off;
      (*hits)++;
    }
  }
  return 0;
}

static bool ProtReadable(DWORD prot) {
  if (prot & (PAGE_NOACCESS | PAGE_GUARD)) return false;
  return (prot & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                  PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

static int ScanPattern(const PatternDef* d, u64 base, u64 size, u64* first) {
  if (first) *first = 0;
  if (!d->compiled || d->len <= 0 || !base || size <= (u64)d->len) return 0;
  int hits = 0;
  u64 end = base + size;
  u64 at = base;
  int guard = 0;
  while (at < end && guard++ < 4096) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((const void*)(uintptr_t)at, &mbi, sizeof(mbi)) != sizeof(mbi)) break;
    u64 rs = (u64)(uintptr_t)mbi.BaseAddress;
    u64 re = rs + (u64)mbi.RegionSize;
    if (re <= at) break;
    if (mbi.State == MEM_COMMIT && ProtReadable(mbi.Protect)) {
      u64 s0 = rs > base ? rs : base;
      u64 s1 = re < end ? re : end;
      if (s1 > s0) ScanChunk(d, s0, s1 - s0, first, &hits);
    }
    at = re;
  }
  return hits;
}
// ---------------------------------------------------------------- lua_State
// lua_gettop/lua_settop are not callable symbols in this build: the compiler
// inlined both and /OPT:REF dropped them (docs/OFFSETS.md 8.5). Both are two
// lines of pointer arithmetic, so the payload does the arithmetic itself from
// the lua_State offsets instead of demanding addresses that do not exist.
static bool PtrAt(u64 base, u32 off, u64* out) {
  u64 a = base + (u64)off;
  if (a < base) return false;
  return read_u64((const void*)(uintptr_t)a, out);
}

static bool WritePtr(u64 addr, u64 v) {
  if (!vq_writable((void*)(uintptr_t)addr, 8)) return false;
  *(u64*)(uintptr_t)addr = v;
  return true;
}

// top >= base, difference a multiple of 16 TValue bytes and below 1 MiB.
static bool StateBounds(u64 L, u64* base, u64* top) {
  u64 b = 0;
  u64 t = 0;
  if (!PtrAt(L, g_offBase, &b) || !PtrAt(L, g_offTop, &t)) return false;
  if (!b || !t) return false;
  if (t < b) return false;
  u64 d = t - b;
  if (d & 15) return false;
  if (d >= (1ull << 20)) return false;
  *base = b;
  *top = t;
  return true;
}

// Upper bound for settop: min(stack_last, contiguous readable run from base).
// A configured stack_last is authoritative when present; otherwise the committed
// heap block that holds the stack is the next best thing.
static u32 StackLimit(u64 L, u64 base) {
  u32 limit = 100000u;
  if (g_offStackLast) {
    u64 sl = 0;
    if (PtrAt(L, g_offStackLast, &sl) && sl > base) {
      u64 cap = (sl - base) >> 4;
      if (cap < (u64)limit) limit = (u32)cap;
    }
  }
  u64 run = 0;
  u64 at = base;
  for (int i = 0; i < 64; i++) {
    if (run >= (u64)limit * 16) break;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((const void*)(uintptr_t)at, &mbi, sizeof(mbi)) != sizeof(mbi)) break;
    if (mbi.State != MEM_COMMIT || !ProtReadable(mbi.Protect)) break;
    u64 rs = (u64)(uintptr_t)mbi.BaseAddress;
    u64 re = rs + (u64)mbi.RegionSize;
    if (re <= at) break;
    run += re - at;
    at = re;
  }
  u64 cap = run >> 4;
  if (cap < (u64)limit) limit = (u32)cap;
  return limit;
}

// gettop = (top - base) / 16 after validating both ends of the stack.
static bool StackGetTop(void* Lv, int* out) {
  if (!Lv || !out) return false;
  u64 L = (u64)(uintptr_t)Lv;
  u64 base = 0;
  u64 top = 0;
  if (!StateBounds(L, &base, &top)) return false;
  if (!vq_readable((const void*)(uintptr_t)base, 16)) return false;
  if (top > base && !vq_readable((const void*)(uintptr_t)(top - 8), 8)) return false;
  *out = (int)((top - base) >> 4);
  return true;
}

// settop writes top = base + n*16, clamped to [0, StackLimit].
static bool StackSetTop(void* Lv, int n) {
  if (!Lv) return false;
  u64 L = (u64)(uintptr_t)Lv;
  u64 base = 0;
  u64 top = 0;
  if (!StateBounds(L, &base, &top)) return false;
  if (n < 0) n = 0;
  u32 limit = StackLimit(L, base);
  if ((u32)n > limit) n = (int)limit;
  u64 nt = base + (u64)n * 16;
  if (nt < base) return false;
  return WritePtr(L + (u64)g_offTop, nt);
}

// The gate from the spec: stack pointers readable, top >= base, sane count,
// ci and global readable. Anything that fails is lua_state_unreadable.
static bool StateValid(u64 L, u32* countOut) {
  if (!L || (L & 7)) return false;
  if (!vq_readable((const void*)(uintptr_t)(L + g_offTop), 8)) return false;
  u64 base = 0;
  u64 top = 0;
  if (!StateBounds(L, &base, &top)) return false;
  // The stack is its own heap block and never the state object itself; its cells
  // live in private memory. Both hold for every real Luau thread.
  if (base == L || top == L) return false;
  if ((base & 7) || (top & 7) || base < 0x10000ull || top < 0x10000ull) return false;
  if (base >= 0x0000800000000000ull || top >= 0x0000800000000000ull) return false;
  MEMORY_BASIC_INFORMATION mbi;
  if (VirtualQuery((const void*)(uintptr_t)base, &mbi, sizeof(mbi)) != sizeof(MEMORY_BASIC_INFORMATION)) return false;
  if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE || !ProtReadable(mbi.Protect)) return false;
  if (!vq_readable((const void*)(uintptr_t)base, 16)) return false;
  if (top > base && !vq_readable((const void*)(uintptr_t)(top - 8), 8)) return false;
  // stack_last (lua_checkstack reads [L+0x60] right after base/top): a real thread
  // keeps base <= top <= stack_last, and the whole stack is one allocation.
  u64 last = 0;
  if (g_offStackLast && PtrAt(L, g_offStackLast, &last)) {
    if (!last || (last & 7) || last < top || last >= 0x0000800000000000ull) return false;
    if ((last - top) > (8ull << 20)) return false;
    MEMORY_BASIC_INFORMATION ml;
    if (VirtualQuery((const void*)(uintptr_t)(last - 8), &ml, sizeof(ml)) != sizeof(MEMORY_BASIC_INFORMATION)) return false;
    if (ml.State != MEM_COMMIT || ml.Type != MEM_PRIVATE || !ProtReadable(ml.Protect)) return false;
    if ((u64)(uintptr_t)ml.BaseAddress != (u64)(uintptr_t)mbi.BaseAddress) return false;
  }
  u64 ci = 0;
  if (PtrAt(L, g_offCi, &ci) && ci && !vq_readable((const void*)(uintptr_t)ci, 0x10)) return false;
  u64 G = 0;
  if (!PtrAt(L, g_offGlobal, &G) || !G) return false;
  if (!vq_readable((const void*)(uintptr_t)G, 0x40)) return false;
  if (countOut) *countOut = (u32)((top - base) >> 4);
  return true;
}

// ---------------------------------------------------------------- heap search
// No usable lua_state_rva: walk committed MEM_PRIVATE (heap) regions, treat
// every aligned word as a candidate lua_State*, then require global_State to
// point back at it (mainthread). Image and mapped sections are skipped: that is
// code, and Hyperion keeps most of it PAGE_NOACCESS anyway.
#define HEAP_CHUNK (64 * 1024)

struct RangeCache {
  u64 lo;
  u64 hi;
  bool ok;
};

static bool RangeOk(RangeCache* c, u64 addr, u32 len) {
  u64 end = addr + (u64)len;
  if (end < addr) return false;
  if (c->hi > c->lo && addr >= c->lo && end <= c->hi) return c->ok;
  c->lo = 0;
  c->hi = 0;
  c->ok = false;
  MEMORY_BASIC_INFORMATION mbi;
  if (VirtualQuery((const void*)(uintptr_t)addr, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
  u64 rs = (u64)(uintptr_t)mbi.BaseAddress;
  u64 re = rs + (u64)mbi.RegionSize;
  if (re <= addr) return false;
  c->lo = rs;
  c->hi = re;
  c->ok = (mbi.State == MEM_COMMIT) && ProtReadable(mbi.Protect) && end <= re;
  return c->ok;
}

static bool WordIsPointer(u64 v) {
  if (v < 0x10000ull) return false;
  if (v >= 0x0000800000000000ull) return false;
  return (v & 7) == 0;
}

// A Lua universe is one allocation: lua_newstate puts the main thread and its
// global_State in the same LG block, and global_State starts with
// lua_State* mainthread. Those two facts are what separate a real state from the
// thousands of heap objects that merely look like one: without them notepad
// produced 6817 "candidates" and the first one passed every other check.
static bool MainthreadPointsAt(u64 G, u64 p, u32* offOut) {
  u64 d = G > p ? G - p : p - G;
  if (d > 0x1000) return false;
  u64 v = 0;
  if (g_mainThreadKnown) {
    if (PtrAt(G, g_offMainThread, &v) && v == p) {
      *offOut = g_offMainThread;
      return true;
    }
    return false;
  }
  if (PtrAt(G, 0, &v) && v == p) {
    *offOut = 0;
    return true;
  }
  // Luau puts mainthread first, but this build does not: walk the head of
  // global_State instead of betting the whole search on one offset.
  for (u32 off = 8; off <= 0x80; off += 8) {
    if (PtrAt(G, off, &v) && v == p) {
      *offOut = off;
      return true;
    }
  }
  return false;
}

// Bounded (~200 ms) sweep. Returns the first candidate that survives the
// mainthread back-check and the stack sanity gate.
static bool FindStateHeuristic(u64* out) {
  u64 t0 = GetTickCount64();
  u8* buf = (u8*)palloc(HEAP_CHUNK);
  if (!buf) return false;
  SYSTEM_INFO si;
  GetSystemInfo(&si);
  u64 maxAddr = (u64)(uintptr_t)si.lpMaximumApplicationAddress;
  u64 at = (u64)(uintptr_t)si.lpMinimumApplicationAddress;
  u64 scanned = 0;
  u32 cands = 0;
  bool found = false;
  RangeCache cHeap = {0, 0, false};
  RangeCache cP = {0, 0, false};
  RangeCache cG = {0, 0, false};
  while (at < maxAddr && !found) {
    if ((GetTickCount64() - t0) > (u64)STATE_SCAN_BUDGET_MS) break;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((const void*)(uintptr_t)at, &mbi, sizeof(mbi)) != sizeof(mbi)) break;
    u64 rs = (u64)(uintptr_t)mbi.BaseAddress;
    u64 re = rs + (u64)mbi.RegionSize;
    if (re <= at) break;
    bool heap = (mbi.State == MEM_COMMIT) && (mbi.Type == MEM_PRIVATE) && ProtReadable(mbi.Protect);
    if (heap) {
      u64 pos = rs;
      while (pos < re && !found) {
        if ((GetTickCount64() - t0) > (u64)STATE_SCAN_BUDGET_MS) break;
        u64 n = re - pos;
        if (n > HEAP_CHUNK) n = HEAP_CHUNK;
        if (!RangeOk(&cHeap, pos, (u32)n)) {
          pos += n;
          continue;
        }
        safe_copy(buf, (const void*)(uintptr_t)pos, (u32)n);
        for (u64 o = 0; o + 8 <= n; o += 8) {
          u64 p = 0;
          pmemcpy(&p, buf + o, 8);
          if (!WordIsPointer(p)) continue;
          if (!RangeOk(&cP, p, g_offTop + 8)) continue;
          cands++;
          u64 G = 0;
          if (!PtrAt(p, g_offGlobal, &G)) continue;
          if (!WordIsPointer(G)) continue;
          if (!RangeOk(&cG, G, 0x100)) continue;
          u32 mtOff = 0;
          if (!MainthreadPointsAt(G, p, &mtOff)) continue;
          if (!StateValid(p, 0)) continue;
          g_offMainThread = mtOff;
          g_mainThreadKnown = true;
          *out = p;
          found = true;
          break;
        }
        pos += n;
        scanned += n;
      }
    }
    if (found) break;
    at = re;
  }
  pfree(buf);
  g_stateCandidates = (u64)cands;
  g_stateScanMb = scanned >> 20;
  g_stateScanMs = GetTickCount64() - t0;
  return found;
}

// ================= inline hook capture =====================================
// This build has no exported lua_newstate and the state is reachable from no
// static cell, so the only reliable source is the RCX of a running Luau entry
// point: lua_tolstring, luaD_call and pcall all take lua_State* first and run
// constantly while the game executes scripts. The first instruction of each is
// exactly five bytes (mov [rsp+disp], reg), so a five-byte JMP is enough and no
// instruction is split. The JMP is removed on the first hit; the stub is left
// resident because another thread may still be executing inside it.
#define CAPTURE_MS 400

static void log_hexv(const char* tag, u64 v);
#define CAPTURE_SLOT 0x40
#define CAPTURE_STUB 0x80

static const u8 kTolstringSig[5] = {0x48, 0x89, 0x5C, 0x24, 0x08};
static const u8 kDcallSig[5]     = {0x48, 0x89, 0x5C, 0x24, 0x10};
static const u8 kPcallSig[5]     = {0x48, 0x89, 0x4C, 0x24, 0x08};

static void* AllocNear(u64 site, u32 size) {
  SYSTEM_INFO si;
  GetSystemInfo(&si);
  u64 gran = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000ull;
  u64 at = site & ~(gran - 1);
  for (int i = 0; i < 0x8000; i++) {
    void* p = VirtualAlloc((void*)(uintptr_t)at, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (p) {
      u64 d = (u64)(uintptr_t)p > site ? (u64)(uintptr_t)p - site : site - (u64)(uintptr_t)p;
      if (d < 0x70000000ull) return p;
      VirtualFree(p, 0, MEM_RELEASE);
    }
    if (at < gran * 2) break;
    at -= gran;
  }
  return 0;
}

static u64 CaptureOnce(u64 fn, u32 waitMs) {
  if (!vq_readable((const void*)(uintptr_t)fn, 16)) return 0;
  const u8* code = (const u8*)(uintptr_t)fn;
  u8* stub = (u8*)AllocNear(fn, CAPTURE_STUB);
  if (!stub) { log_add("warn", "cap-no-stub"); return 0; }
  pmemset(stub, 0xCC, CAPTURE_STUB);
  // mov [rip+CAPTURE_SLOT], rcx
  stub[0] = 0x48; stub[1] = 0x89; stub[2] = 0x0D;
  *(u32*)(stub + 3) = (u32)(CAPTURE_SLOT - 7);
  // the displaced original instruction, then back to fn+5
  pmemcpy(stub + 7, code, 5);
  stub[12] = 0xE9;
  i64 back = (i64)(u64)(fn + 5) - (i64)(u64)(stub + 17);
  if (back > 0x7FFFFFFF || back < -0x80000000) return 0;
  *(u32*)(stub + 13) = (u32)back;
  FlushInstructionCache(GetCurrentProcess(), stub, CAPTURE_SLOT + 8);

  DWORD old = 0;
  if (!VirtualProtect((void*)(uintptr_t)fn, 5, PAGE_EXECUTE_READWRITE, &old)) { log_hexv("cap-protect-fail", (u64)GetLastError()); return 0; }
  u8 patch[5];
  patch[0] = 0xE9;
  i64 rel = (i64)(u64)stub - (i64)(u64)(fn + 5);
  if (rel > 0x7FFFFFFF || rel < -0x80000000) {
    VirtualProtect((void*)(uintptr_t)fn, 5, old, &old);
    return 0;
  }
  *(u32*)(patch + 1) = (u32)rel;
  pmemcpy((void*)(uintptr_t)fn, patch, 5);
  FlushInstructionCache(GetCurrentProcess(), (void*)(uintptr_t)fn, 5);
  log_hexv("cap-patched", (u64)fn);
  log_hexv("cap-stub", (u64)(uintptr_t)stub);
  Sleep(60);
  log_hexv("cap-still", (u64)*(volatile u8*)(uintptr_t)fn);

  u64 got = 0;
  u64 t0 = GetTickCount64();
  while ((GetTickCount64() - t0) < (u64)waitMs) {
    u64 v = *(volatile u64*)(stub + CAPTURE_SLOT);
    if (v) { got = v; break; }
    Sleep(1);
  }
  VirtualProtect((void*)(uintptr_t)fn, 5, PAGE_EXECUTE_READWRITE, &old);
  pmemcpy((void*)(uintptr_t)fn, code, 5);
  VirtualProtect((void*)(uintptr_t)fn, 5, old, &old);
  FlushInstructionCache(GetCurrentProcess(), (void*)(uintptr_t)fn, 5);
  return got;
}

static u64 g_entryRip;
static u64 g_entryRsp;

static void log_hexv(const char* tag, u64 v) {
  char b[64];
  int n = 0;
  while (tag[n] && n < 31) { b[n] = tag[n]; n++; }
  b[n++] = '=';
  for (int s = 60; s >= 0; s -= 4) b[n++] = "0123456789abcdef"[(v >> s) & 0xF];
  b[n] = 0;
  log_add("info", b);
}

void ex_set_entry(u64 rip, u64 rsp) {
  g_entryRip = rip;
  g_entryRsp = rsp;
}

// Path 3a: read the hijacked thread's own stack. Whatever the thread was doing,
// a Luau frame that is currently parked (wait, lock, dispatch) still has the
// lua_State* it was called with somewhere in its stack slots, and the stack is
// readable without touching .text - so no Hyperion-visible modification.
static bool CaptureStateFromStack(u64 rsp, u64* out) {
  if (!rsp) return false;
  u64 teb = __readgsqword(0x30);
  if (!teb) return false;
  u64 sb = 0;
  if (!read_u64((const void*)(uintptr_t)(teb + 0x08), &sb)) return false;
  if (!sb || sb <= rsp) return false;
  if (sb - rsp > 0x400000ull) return false;
  u64 from = (rsp + 7) & ~7ull;
  for (u64 a = from; a + 8 <= sb; a += 8) {
    u64 v = 0;
    if (!read_u64((const void*)(uintptr_t)a, &v)) continue;
    if (!WordIsPointer(v)) continue;
    if (!vq_readable((const void*)(uintptr_t)(v + 0x50), 0x40)) continue;
    if (StateValid(v, 0)) { *out = v; return true; }
  }
  return false;
}

static bool CaptureStateViaHook(u64* out) {
  struct Probe { u32 rva; const u8* sig; } trials[3];
  // pcall first: it is entered for every scripted call, so a missed hook means
  // the patch never executed rather than the function never running.
  trials[0].rva = 0x259B710u; trials[0].sig = kPcallSig;      // lua_pcall
  trials[1].rva = 0x255DF40u; trials[1].sig = kTolstringSig;  // lua_tolstring
  trials[2].rva = 0x2551C90u; trials[2].sig = kDcallSig;      // luaD_call
  if (!g_game.found) return false;
  for (int i = 0; i < 3; i++) {
    u64 fn = g_game.base + (u64)trials[i].rva;
    if (!vq_readable((const void*)(uintptr_t)fn, 8)) continue;
    const u8* code = (const u8*)(uintptr_t)fn;
    bool same = true;
    for (int k = 0; k < 5; k++) if (code[k] != trials[i].sig[k]) { same = false; break; }
    if (!same) continue;
    log_hexv("hook-try", (u64)trials[i].rva);
    u64 L = CaptureOnce(fn, CAPTURE_MS);
    if (!L) { log_add("warn", "hook-miss"); continue; }
    log_add("info", "hook-hit");
    if (StateValid(L, 0)) { *out = L; return true; }
    log_add("warn", "hook-invalid");
  }
  return false;
}

static int FnSlotByName(const char* name);

// Path 1 (lua_state_rva from the config) then path 2 (heap heuristic). Either
// one has to pass StateValid, otherwise the reason is lua_state_unreadable /
// lua_state_not_found and exec refuses to touch the VM.
static bool ResolveLuaState() {
  g_luaState = 0;
  g_stateSource = "";
  if (g_hasLuaRva && g_luaRva) {
    u64 cell = g_game.base + g_luaRva;
    u64 st = 0;
    if (!vq_readable((const void*)(uintptr_t)cell, 8)) {
      pstrcopy(g_stateReason, sizeof(g_stateReason), "lua_state_cell_unreadable");
    } else if (!read_u64((const void*)(uintptr_t)cell, &st) || !st) {
      pstrcopy(g_stateReason, sizeof(g_stateReason), "lua_state_null");
    } else if (StateValid(st, 0)) {
      g_luaState = st;
      g_stateSource = "rva";
      g_stateReason[0] = 0;
      return true;
    } else {
      pstrcopy(g_stateReason, sizeof(g_stateReason), "lua_state_unreadable");
    }
  }
  // Negative answers are reused for a few seconds: a state request calls
  // ex_refresh twice and the GUI polls it, so a 200 ms sweep per call is not
  // affordable.
  u32 now = (u32)GetTickCount();
  if (!g_stateSearchFound && g_stateSearchBase == g_game.base &&
      (u32)(now - (u32)g_stateSearchTick) < STATE_SCAN_TTL_MS) {
    if (!g_stateReason[0]) pstrcopy(g_stateReason, sizeof(g_stateReason), "lua_state_not_found");
    return false;
  }
  log_add("info", "resolve-heap");
  u64 found = 0;
  bool ok = FindStateHeuristic(&found);
  log_add(ok ? "info" : "warn", ok ? "resolve-heap-hit" : "resolve-heap-miss");
  g_stateSearchTick = (u64)now;
  g_stateSearchBase = g_game.base;
  g_stateSearchFound = ok;
  if (ok) {
    log_hexv("heap-L", found);
    g_luaState = found;
    g_stateSource = "heap";
    g_stateReason[0] = 0;
    return true;
  }
  // Path 3a: the hijacked thread's own stack. No .text is touched, so
  // Hyperion has nothing to see, and a parked Luau frame keeps its
  // lua_State* in a stack slot.
  u64 stacked = 0;
  log_add("info", "resolve-stack");
  bool stackOk = CaptureStateFromStack(g_entryRsp, &stacked);
  log_add(stackOk ? "info" : "warn", stackOk ? "resolve-stack-hit" : "resolve-stack-miss");
  if (stackOk) {
    log_hexv("stack-L", stacked);
    g_luaState = stacked;
    g_stateSource = "stack";
    g_stateSearchFound = true;
    g_stateReason[0] = 0;
    return true;
  }
  // Path 3b: hook lua_tolstring then luaD_call and take RCX. Costs up to
  // CAPTURE_MS each and writes five bytes into .text, which is the expensive
  // part on a protected build - kept last for that reason.
  // The inline .text hook is disabled: AllocNear cannot find a free page
  // within +-2 GB of a 154 MB image, so the hook never installs, and a patch
  // into protected .text is a detection risk for no gain.
  u64 hooked = 0;
  if (hooked && CaptureStateViaHook(&hooked)) {
    g_luaState = hooked;
    g_stateSource = "hook";
    g_stateSearchFound = true;
    g_stateReason[0] = 0;
    return true;
  }
  g_stateSource = "";
  if (!g_stateReason[0]) pstrcopy(g_stateReason, sizeof(g_stateReason), "lua_state_not_found");
  return false;
}

// required is only honoured for names the payload actually calls. gettop and
// settop are computed from the state, so a config that marks them required does
// not stall the executor on symbols this build does not have.
static bool RequiredNamesMissing() {
  for (int i = 0; i < g_patCount; i++) {
    PatternDef* d = &g_pat[i];
    int slot = FnSlotByName(d->name);
    if (slot < 0) continue;
    if (slot == 7 || slot == 8) continue;
    if (!d->required) continue;
    if (!g_fn[slot]) return true;
  }
  return false;
}

// ------------------------------------------------------------ load discovery
static bool ModuleRangeOk(u64 a, u64 n) {
  if (!g_game.found || !g_game.size) return false;
  u64 base = g_game.base;
  u64 end = base + g_game.size;
  if (a < base) return false;
  if (n > end || a > end - n) return false;
  return true;
}

// Every e8 rel32 whose target is exactly `target`. Only committed, readable,
// executable regions are walked: Hyperion maps the rest PAGE_NOACCESS and
// VirtualQuery reports that before a read ever faults.
static int CollectCallers(u64 target, u64* sites, int maxSites, int* total) {
  int n = 0;
  *total = 0;
  if (!target || !g_game.found) return 0;
  const u32 kChunk = 1u << 20;
  u8* buf = (u8*)palloc(kChunk);
  if (!buf) return 0;
  u64 at = g_game.base;
  u64 end = g_game.base + g_game.size;
  while (at + 5 <= end) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((const void*)(uintptr_t)at, &mbi, sizeof(mbi)) != sizeof(mbi)) break;
    u64 rs = (u64)(uintptr_t)mbi.BaseAddress;
    u64 re = rs + (u64)mbi.RegionSize;
    if (re <= at) break;
    bool code = (mbi.State == MEM_COMMIT) && ProtReadable(mbi.Protect) &&
                (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                                PAGE_EXECUTE_WRITECOPY)) != 0;
    if (!code) { at = re; continue; }
    if (at < rs) at = rs;
    if (re > end) re = end;
    u64 pos = at;
    while (pos + 5 <= re) {
      u64 want = re - pos;
      if (want > kChunk) want = kChunk;
      if (!vq_readable((const void*)(uintptr_t)pos, (u32)want)) { pos += want; break; }
      safe_copy(buf, (const void*)(uintptr_t)pos, (u32)want);
      for (u64 i = 0; i + 5 <= want; i++) {
        if (buf[i] != 0xE8) continue;
        int rel = 0;
        pmemcpy(&rel, buf + i + 1, 4);
        u64 site = pos + i;
        u64 dst = (u64)((i64)site + 5 + (i64)rel);
        if (dst != target) continue;
        (*total)++;
        if (n < maxSites) sites[n++] = site;
      }
      if (want >= kChunk) pos += want - 4;
      else pos += want;
    }
    at = re;
  }
  pfree(buf);
  return n;
}

// Start of the function containing `site`: the byte after the last int3 run
// before it. Without symbols, that padding is the only function boundary the
// image exposes.
static u64 FunctionStart(u64 site) {
  const u32 kBack = 0x800;
  if (!g_game.found) return 0;
  u64 lo = site > (u64)kBack ? site - (u64)kBack : g_game.base;
  if (lo >= site) return 0;
  u32 n = (u32)(site - lo);
  if (!vq_readable((const void*)(uintptr_t)lo, n)) return 0;
  u8* buf = (u8*)palloc(n);
  if (!buf) return 0;
  safe_copy(buf, (const void*)(uintptr_t)lo, n);
  u64 start = 0;
  for (u32 i = 0; i + 1 < n; i++) {
    if (buf[i] != 0xCC) continue;
    u32 j = i;
    while (j < n && buf[j] == 0xCC) j++;
    if (j < n) start = lo + j;
    i = j;
  }
  pfree(buf);
  return start;
}

// luaD_protectedparser passes the parser entry point as lea rdx,[rip+x] right
// before the call; luaD_pcall receives its function pointer in a register, so
// the lea is what tells the two callers of luaD_rawrunprotected apart.
static bool HasLeaRdx(u64 site) {
  u8 win[32];
  if (site < 32) return false;
  u64 lo = site - 32;
  if (!vq_readable((const void*)(uintptr_t)lo, 32)) return false;
  safe_copy(win, (const void*)(uintptr_t)lo, 32);
  for (int k = 0; k + 3 <= 32; k++) {
    if (win[k] == 0x48 && win[k + 1] == 0x8D && win[k + 2] == 0x15) return true;
  }
  return false;
}

static void DiscoverLoad() {
  g_loadCandCount = 0;
  g_xrefCalls = 0;
  if (!g_game.found || !g_fn[IDX_RAWRUN]) return;
  u64 sites[64];
  int total = 0;
  int n = CollectCallers(g_fn[IDX_RAWRUN], sites, 64, &total);
  g_xrefCalls = total;
  log_hexv("rawrun-calls", (u64)total);
  if (n <= 0) return;
  u64 parser[8];
  int np = 0;
  for (int i = 0; i < n && np < 8; i++) {
    if (!HasLeaRdx(sites[i])) continue;
    u64 fn = FunctionStart(sites[i]);
    if (!fn || !ModuleRangeOk(fn, 1)) continue;
    bool dup = false;
    for (int q = 0; q < np; q++) if (parser[q] == fn) dup = true;
    if (!dup) parser[np++] = fn;
  }
  if (np) log_hexv("protectedparser", parser[0]);
  for (int i = 0; i < np && g_loadCandCount < LOAD_CAND_MAX; i++) {
    u64 cs[32];
    int t2 = 0;
    int m = CollectCallers(parser[i], cs, 32, &t2);
    for (int k = 0; k < m && g_loadCandCount < LOAD_CAND_MAX; k++) {
      u64 fn = FunctionStart(cs[k]);
      if (!fn || !ModuleRangeOk(fn, 1)) continue;
      bool dup = false;
      for (int q = 0; q < g_loadCandCount; q++) if (g_loadCand[q] == fn) dup = true;
      if (!dup) g_loadCand[g_loadCandCount++] = fn;
    }
  }
  for (int i = 0; i < g_loadCandCount; i++) log_hexv("load-cand", g_loadCand[i]);
}

static void ResolveFunctions() {
  for (int i = 0; i < FN_COUNT; i++) {
    g_fn[i] = 0;
    g_fnHits[i] = 0;
  }
  for (int i = 0; i < g_patCount; i++) {
    g_pat[i].hits = 0;
    g_pat[i].addr = 0;
  }
  g_passCount = 0;
  g_rvaUsed = 0;
  g_loadCandCount = 0;
  if (!g_game.found) return;
  // Confirmed addresses first: they are facts about this build, while every
  // pattern below is still a guess. A stale entry is rejected by the
  // readability and int3 checks, so it degrades to "signatures only".
  for (int i = 0; i < FN_COUNT; i++) {
    u64 a = g_rvaFn[i];
    if (!a) continue;
    u64 addr = g_game.base + a;
    if (!ModuleRangeOk(addr, 8) || !vq_readable((const void*)(uintptr_t)addr, 8)) {
      log_hexv("rva-unreadable", a);
      continue;
    }
    const u8* c = (const u8*)(uintptr_t)addr;
    if (c[0] == 0xCC || (c[0] == 0 && c[1] == 0)) {
      log_hexv("rva-stub", a);
      continue;
    }
    g_fn[i] = addr;
    g_fnHits[i] = 1;
    g_rvaUsed++;
  }
  if (g_rvaUsed) log_hexv("rva-used", (u64)g_rvaUsed);
  if (!g_fn[IDX_LOAD] && g_fn[IDX_RAWRUN]) DiscoverLoad();
  if (!g_fn[IDX_LOAD] && g_loadProbe && g_loadCandCount == 1) {
    g_fn[IDX_LOAD] = g_loadCand[0];
    log_add("info", "load-probe-accept");
  }
  if (g_patCount == 0) return;
  // Hyperion decrypts pages while the client executes: a signature behind
  // PAGE_NOACCESS right now may be readable on the next pass.
  for (int pass = 0; pass < SCAN_PASSES; pass++) {
    g_passCount = pass + 1;
    for (int i = 0; i < g_patCount; i++) {
      PatternDef* d = &g_pat[i];
      if (d->hits > 0) continue;
      u64 first = 0;
      int hits = ScanPattern(d, g_game.base, g_game.size, &first);
      if (hits <= 0 || !first) continue;
      d->hits = hits;
      d->addr = first + (u64)d->offset;
      int slot = FnSlotByName(d->name);
      if (slot >= 0 && !g_fn[slot]) {
        g_fn[slot] = d->addr;
        g_fnHits[slot] = hits;
      }
    }
    if (!RequiredNamesMissing()) break;
    if (pass + 1 < SCAN_PASSES) Sleep(SCAN_PASS_MS);
  }
}

static void ex_refresh(bool force) {
  g_ready = false;
  LoadOffsets(force);
  const char* gname = g_gameModule[0] ? g_gameModule : "RobloxPlayerBeta.dll";
  g_game.found = false;
  g_game.base = 0;
  g_game.size = 0;
  if (!GetModuleByName(gname, &g_game)) {
    pstrcopy(g_reason, sizeof(g_reason), "game_module_not_found");
    return;
  }
  if (!g_cfgLoaded) {
    pstrcopy(g_reason, sizeof(g_reason), "offsets_not_found");
    return;
  }
  if (!g_scanned || force) {
    ResolveFunctions();
    g_scanned = true;
  }
  // The state is resolved even when functions are missing: diagnose is the only
  // window into a live build, and it has to show both halves.
  bool stateOk = ResolveLuaState();
  if (RequiredNamesMissing()) {
    pstrcopy(g_reason, sizeof(g_reason), "patterns_not_found");
    return;
  }
  if (!stateOk) {
    pstrcopy(g_reason, sizeof(g_reason), g_stateReason[0] ? g_stateReason : "lua_state_unreadable");
    return;
  }
  g_ready = true;
  g_reason[0] = 0;
}

bool ex_ready() {
  return g_ready;
}

static int FnSlotByName(const char* name) {
  for (int k = 0; k < FN_COUNT; k++) {
    if (pstreq(name, kFnNames[k])) return k;
  }
  return -1;
}

// Object keys arrive with a length and no terminator, so a JSON key cannot be
// handed to pstreq.
static int FnSlotByNameN(const char* name, u32 n) {
  if (!name || !n || n >= BLOX_NAME_MAX) return -1;
  char tmp[BLOX_NAME_MAX];
  pmemcpy(tmp, name, n);
  tmp[n] = 0;
  return FnSlotByName(tmp);
}

// "missing" lists the patterns that were required but did not resolve. With no
// offsets file at all there is no required set, so every known symbol is missing.

// Diagnostic only: list heap pointers whose first bytes look like a Luau
// lua_State. No mainthread back-check and no stack gate beyond ordering, so the
// caller can eyeball real layouts when the strict resolver says no.
static u64 ScanRawStates(OutBuf* b, int limit) {
  u8* buf = (u8*)palloc(HEAP_CHUNK);
  if (!buf) return 0;
  SYSTEM_INFO si;
  GetSystemInfo(&si);
  u64 maxAddr = (u64)(uintptr_t)si.lpMaximumApplicationAddress;
  u64 at = (u64)(uintptr_t)si.lpMinimumApplicationAddress;
  u64 t0 = GetTickCount64();
  u64 found = 0;
  bool first = true;
  RangeCache cHeap = {0, 0, false};
  RangeCache cP = {0, 0, false};
  while (at < maxAddr) {
    if ((GetTickCount64() - t0) > 2000) break;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((const void*)(uintptr_t)at, &mbi, sizeof(mbi)) != sizeof(mbi)) break;
    u64 rs = (u64)(uintptr_t)mbi.BaseAddress;
    u64 re = rs + (u64)mbi.RegionSize;
    if (re <= at) break;
    if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && ProtReadable(mbi.Protect)) {
      u64 pos = rs;
      while (pos < re) {
        u64 n = re - pos;
        if (n > HEAP_CHUNK) n = HEAP_CHUNK;
        if (!RangeOk(&cHeap, pos, (u32)n)) { pos += n; continue; }
        safe_copy(buf, (const void*)(uintptr_t)pos, (u32)n);
        for (u64 o = 0; o + 8 <= n; o += 8) {
          u64 p = 0;
          pmemcpy(&p, buf + o, 8);
          if (!WordIsPointer(p)) continue;
          if (!RangeOk(&cP, p, 0x90)) continue;
          const u8* hdr = (const u8*)(uintptr_t)p;
          if (hdr[1] != 9) continue;
          u64 v[7];
          pmemcpy(v, hdr + 0x50, 56);
          if (v[0] < 0x10000 || v[1] < 0x10000 || v[2] < 0x10000 || v[3] < 0x10000) continue;
          if (v[4] < 0x10000 || v[5] < 0x10000 || v[6] < 0x10000) continue;
          if (!(v[4] < v[5] && v[5] <= v[6] && v[6] <= v[2])) continue;
          if ((v[2] - v[4]) > 128000) continue;
          if (!first) out_lit(b, ",");
          first = false;
          out_lit(b, "{\"L\":");
          out_qhex(b, p);
          out_lit(b, ",\"gt\":");
          out_qhex(b, v[0]);
          out_lit(b, ",\"ci\":");
          out_qhex(b, v[1]);
          out_lit(b, ",\"last\":");
          out_qhex(b, v[2]);
          out_lit(b, ",\"G\":");
          out_qhex(b, v[3]);
          out_lit(b, ",\"stack\":");
          out_qhex(b, v[4]);
          out_lit(b, ",\"base\":");
          out_qhex(b, v[5]);
          out_lit(b, ",\"top\":");
          out_qhex(b, v[6]);
          out_lit(b, "}");
          found++;
          if ((int)found >= limit) { pfree(buf); return found; }
        }
        pos += n;
      }
    }
    at = re;
  }
  pfree(buf);
  return found;
}

static void DumpMissing(OutBuf* b) {
  out_lit(b, "[");
  bool first = true;
  if (g_patCount > 0) {
    for (int i = 0; i < g_patCount; i++) {
      if (!g_pat[i].required) continue;
      int slot = FnSlotByName(g_pat[i].name);
      // gettop/settop are computed from lua_State: never "missing".
      if (slot == IDX_GETTOP || slot == IDX_SETTOP) continue;
      if (slot >= 0 && g_fn[slot]) continue;
      // A name the payload does not call still counts as missing when its
      // signature found nothing, so a typo in the config cannot hide.
      if (slot < 0 && g_pat[i].hits > 0) continue;
      if (!first) out_lit(b, ",");
      first = false;
      out_cstr(b, g_pat[i].name);
    }
  } else {
    for (int k = 0; k < FN_COUNT; k++) {
      if (k == IDX_GETTOP || k == IDX_SETTOP) continue;
      if (g_fn[k]) continue;
      if (!first) out_lit(b, ",");
      first = false;
      out_cstr(b, kFnNames[k]);
    }
  }
  out_lit(b, "]");
}

bool ex_game_dump(OutBuf* b) {
  ex_refresh(false);
  if (!g_game.found) {
    out_null(b);
    return false;
  }
  out_lit(b, "{\"name\":");
  out_cstr(b, g_game.name);
  out_lit(b, ",\"base\":");
  out_qhex(b, g_game.base);
  out_lit(b, ",\"size\":");
  out_qhex(b, g_game.size);
  out_lit(b, "}");
  return true;
}

void ex_dump(OutBuf* b, bool rescan) {
  ex_refresh(rescan);
  out_lit(b, "{\"ready\":");
  out_bool(b, g_ready);
  out_lit(b, ",\"reason\":");
  out_cstr(b, g_ready ? "" : g_reason);
  out_lit(b, ",\"missing\":");
  DumpMissing(b);
  out_lit(b, ",\"resolved\":{");
  bool first = true;
  for (int k = 0; k < FN_COUNT; k++) {
    if (!g_fn[k]) continue;
    if (!first) out_lit(b, ",");
    first = false;
    out_cstr(b, kFnNames[k]);
    out_lit(b, ":");
    out_qhex(b, g_fn[k]);
  }
  out_lit(b, "},\"offsets_file\":");
  out_cstr(b, g_cfgPathU);
  out_lit(b, ",\"game_module\":");
  out_cstr(b, g_game.found ? g_game.name : "");
  out_lit(b, ",\"game\":");
  if (g_game.found) {
    out_lit(b, "{\"name\":");
    out_cstr(b, g_game.name);
    out_lit(b, ",\"base\":");
    out_qhex(b, g_game.base);
    out_lit(b, ",\"size\":");
    out_qhex(b, g_game.size);
    out_lit(b, "}");
  } else {
    out_null(b);
  }
  out_lit(b, ",\"config_loaded\":");
  out_bool(b, g_cfgLoaded);
  out_lit(b, ",\"patterns\":");
  out_u64(b, (u64)g_patCount);
  out_lit(b, ",\"scan_passes\":");
  out_u64(b, (u64)g_passCount);
  out_lit(b, ",\"rva_used\":");
  out_u64(b, (u64)g_rvaUsed);
  out_lit(b, ",\"xref_calls\":");
  out_u64(b, (u64)g_xrefCalls);
  out_lit(b, ",\"load_candidates\":[");
  for (int i = 0; i < g_loadCandCount; i++) {
    if (i) out_lit(b, ",");
    out_qhex(b, g_loadCand[i]);
  }
  out_lit(b, "]");
  out_lit(b, ",\"state_offsets\":{\"global\":");
  out_qhex(b, (u64)g_offGlobal);
  out_lit(b, ",\"ci\":");
  out_qhex(b, (u64)g_offCi);
  out_lit(b, ",\"base\":");
  out_qhex(b, (u64)g_offBase);
  out_lit(b, ",\"top\":");
  out_qhex(b, (u64)g_offTop);
  out_lit(b, ",\"stack_last\":");
  if (g_offStackLast) out_qhex(b, (u64)g_offStackLast);
  else out_null(b);
  out_lit(b, ",\"mainthread\":");
  if (g_mainThreadKnown) out_qhex(b, (u64)g_offMainThread);
  else out_null(b);
  out_lit(b, "}");
  out_lit(b, ",\"lua_state_source\":");
  out_cstr(b, g_stateSource ? g_stateSource : "");
  out_lit(b, ",\"lua_state_candidates\":");
  out_u64(b, g_stateCandidates);
  out_lit(b, ",\"state_scan_ms\":");
  out_u64(b, g_stateScanMs);
  out_lit(b, ",\"state_scan_mb\":");
  out_u64(b, g_stateScanMb);
  if (rescan) {
    out_lit(b, ",\"raw\":[");
    g_stateCandidates = ScanRawStates(b, 12);
    out_lit(b, "]");
  }
  out_lit(b, ",\"lua_state\":");
  if (g_luaState) out_qhex(b, g_luaState);
  else out_null(b);
  out_lit(b, ",\"stack\":");
  {
    u64 sbase = 0;
    u64 stop = 0;
    if (g_luaState && StateBounds(g_luaState, &sbase, &stop)) {
      out_lit(b, "{\"base\":");
      out_qhex(b, sbase);
      out_lit(b, ",\"top\":");
      out_qhex(b, stop);
      out_lit(b, ",\"count\":");
      out_u64(b, (stop - sbase) >> 4);
      out_lit(b, ",\"limit\":");
      out_u64(b, (u64)StackLimit(g_luaState, sbase));
      out_lit(b, "}");
    } else {
      out_null(b);
    }
  }
  out_lit(b, ",\"diagnose\":[");
  for (int i = 0; i < g_patCount; i++) {
    PatternDef* d = &g_pat[i];
    if (i) out_lit(b, ",");
    out_lit(b, "{\"name\":");
    out_cstr(b, d->name);
    out_lit(b, ",\"pattern\":");
    out_cstr(b, d->pat);
    out_lit(b, ",\"hits\":");
    out_u64(b, (u64)d->hits);
    out_lit(b, ",\"addr\":");
    if (d->addr) out_qhex(b, d->addr);
    else out_null(b);
    out_lit(b, ",\"required\":");
    out_bool(b, d->required);
    out_lit(b, "}");
  }
  out_lit(b, "]}");
}

// ---------------------------------------------------------------- luau
typedef void* (__cdecl *PFN_newthread)(void* L);
typedef int (__cdecl *PFN_load)(void* L, const char* chunkname, const char* data, size_t size, int env);
typedef int (__cdecl *PFN_pcall)(void* L, int nargs, int nresults, int errfunc);
typedef const char* (__cdecl *PFN_tolstring)(void* L, int idx, size_t* len);
typedef void (__cdecl *PFN_pushcclosure)(void* L, int(__cdecl* fn)(void*), int nup);
typedef void (__cdecl *PFN_setglobal)(void* L, const char* name);
typedef int (__cdecl *PFN_gettop)(void* L);
typedef void (__cdecl *PFN_settop)(void* L, int idx);

struct ExecSlot {
  volatile LONG running;
  char* script;
  u32 scriptLen;
  HANDLE ev;
  HANDLE thread;
  u32 durationMs;
  ExecOutcome* out;
};

static ExecSlot g_slot;
static ExecOutcome* g_outcome;

static PFN_tolstring FnToLString() { return (PFN_tolstring)(uintptr_t)g_fn[IDX_TOLSTRING]; }

// Prefers a real lua_gettop/lua_settop when a config managed to resolve one;
// otherwise the pointer arithmetic from the state offsets. Computed gettop
// cannot lie about the stack, so -1 means "state does not validate".
static int LuaTop(void* L) {
  if (g_fn[IDX_GETTOP]) {
    PFN_gettop g = (PFN_gettop)(uintptr_t)g_fn[IDX_GETTOP];
    int n = g(L);
    return n < 0 ? 0 : n;
  }
  int n = 0;
  if (!StackGetTop(L, &n)) return -1;
  return n;
}

static bool LuaSetTop(void* L, int n) {
  if (g_fn[IDX_SETTOP]) {
    PFN_settop s = (PFN_settop)(uintptr_t)g_fn[IDX_SETTOP];
    s(L, n);
    return true;
  }
  return StackSetTop(L, n);
}

static void CaptureLine(const char* level, const char* text) {
  log_add(level, text);
  if (!g_slot.out) return;
  if (!g_slot.running) return;
  int idx = g_slot.out->outCount;
  if (idx < 0 || idx >= BLOX_CAPTURE_LINES) return;
  pstrcopy(g_slot.out->output[idx], BLOX_LOG_TEXT, text);
  g_slot.out->outCount = idx + 1;
}

static void CollectArgs(void* L, const char* level) {
  PFN_tolstring tol = FnToLString();
  if (!tol) return;
  char buf[BLOX_LOG_TEXT];
  u32 pos = 0;
  int top = LuaTop(L);
  if (top < 0) return;
  if (top > 32) top = 32;
  for (int i = 1; i <= top; i++) {
    if (i > 1) { if (pos + 1 < sizeof(buf)) buf[pos++] = '\t'; }
    size_t slen = 0;
    const char* s = tol(L, i, &slen);
    if (!s) {
      const char* nil = "nil";
      for (u32 k = 0; k < 3 && pos + 1 < sizeof(buf); k++) buf[pos++] = nil[k];
      continue;
    }
    u32 n = (u32)slen;
    if (n > 400) n = 400;
    if (!vq_readable(s, n)) continue;
    if (pos + n > sizeof(buf) - 1) n = (u32)sizeof(buf) - 1 - pos;
    for (u32 k = 0; k < n; k++) buf[pos++] = s[k];
  }
  buf[pos] = 0;
  CaptureLine(level, buf);
}

static int __cdecl PrintHook(void* L) {
  CollectArgs(L, "print");
  return 0;
}

static int __cdecl WarnHook(void* L) {
  CollectArgs(L, "warn");
  return 0;
}

static void SetErr(ExecOutcome* o, const char* code, const char* detail) {
  o->ok = false;
  char buf[512];
  buf[0] = 0;
  pstrcat(buf, sizeof(buf), code);
  pstrcat(buf, sizeof(buf), ": ");
  pstrcat(buf, sizeof(buf), detail ? detail : "unknown");
  pstrcopy(o->error, sizeof(o->error), buf);
}

static void SetLuaErr(ExecOutcome* o, const char* prefix, const char* msg, u32 msgLen) {
  char buf[420];
  pstrcopy(buf, sizeof(buf), prefix);
  u32 pos = pstrlen(buf);
  u32 n = msgLen;
  if (n > sizeof(buf) - pos - 1) n = (u32)sizeof(buf) - pos - 1;
  for (u32 i = 0; i < n; i++) buf[pos + i] = msg[i];
  buf[pos + n] = 0;
  SetErr(o, "internal", buf);
}

// Puts the global state's stack pointer back where it was after newthread
// pushed the thread. A failure here leaks one stack slot, so it is logged.
static void RestoreTop(void* L, int top0) {
  if (!LuaSetTop(L, top0)) log_add("warn", "lua_settop restore failed");
}


// --- reduced execution path -------------------------------------------------
// luaD_rawrunprotected protects a call the same way lua_pcall does, but it takes
// a Pfunc (void (*)(lua_State*, void*)) instead of a chunk, so the actual call is
// issued from a thunk. This is what runs while lua_pcall, lua_newthread,
// lua_pushcclosure and lua_setglobal are still unresolved: load the chunk with
// luau_load, then luaD_call it under luaD_rawrunprotected on the caller's thread.
typedef void (__cdecl *PFN_dcall)(void* L, void* func, int nresults);
typedef int (__cdecl *PFN_rawrun)(void* L, void (*fn)(void*, void*), void* ud);

struct RawCallUd {
  PFN_dcall dcall;
  void* L;
  int nresults;
};

static void __cdecl RawCallThunk(void* L, void* ud) {
  RawCallUd* u = (RawCallUd*)ud;
  if (!u || !u->dcall || !L) return;
  u64 top = 0;
  if (!PtrAt((u64)(uintptr_t)L, g_offTop, &top) || !top) return;
  // luau_load left the closure on top, so the callable sits at top-0x10.
  if (!vq_readable((const void*)(uintptr_t)(top - 16), 16)) return;
  u->dcall(L, (void*)(uintptr_t)(top - 16), u->nresults);
}

static void CopyResult(PFN_tolstring tol, void* L, ExecOutcome* o) {
  o->hasResult = false;
  int t = LuaTop(L);
  if (t < 1) return;
  size_t rlen = 0;
  const char* r = tol(L, -1, &rlen);
  if (!r || rlen == 0 || !vq_readable(r, (u32)rlen)) return;
  u32 n = (u32)rlen;
  if (n > sizeof(o->result) - 1) n = (u32)sizeof(o->result) - 1;
  for (u32 i = 0; i < n; i++) o->result[i] = r[i];
  o->result[n] = 0;
  o->hasResult = true;
}

// No libc here, so the status code is formatted by hand.
static void HexStatus(char* b, u32 cap, int status) {
  static const char* d = "0123456789abcdef";
  const char* pre = "runtime error: status=0x";
  char tmp[16];
  u32 v = (u32)status;
  u32 n = 0;
  do {
    tmp[n++] = d[v & 0xF];
    v >>= 4;
  } while (v && n < sizeof(tmp));
  u32 pos = 0;
  for (u32 i = 0; pre[i] && pos + 1 < cap; i++) b[pos++] = pre[i];
  for (u32 i = 0; i < n && pos + 1 < cap; i++) b[pos++] = tmp[n - 1 - i];
  b[pos] = 0;
}

static bool RunScriptRaw(PFN_load load, PFN_tolstring tol, PFN_dcall dcall,
                         PFN_rawrun rawrun, const char* script, u32 len, ExecOutcome* o) {
  void* L = (void*)(uintptr_t)g_luaState;
  int top0 = LuaTop(L);
  if (top0 < 0) {
    SetErr(o, "executor_not_ready", "lua_state_unreadable: cannot compute gettop");
    return false;
  }
  int st = load(L, "=bloxagent", script, len, 0);
  if (st != 0) {
    size_t elen = 0;
    const char* e = tol(L, -1, &elen);
    if (e && elen && vq_readable(e, (u32)elen)) SetLuaErr(o, "luau_load failed: ", e, (u32)elen);
    else SetErr(o, "internal", "luau_load failed (no error message)");
    RestoreTop(L, top0);
    return false;
  }
  RawCallUd ud;
  ud.dcall = dcall;
  ud.L = L;
  ud.nresults = 1;
  int status = rawrun(L, &RawCallThunk, &ud);
  if (status != 0) {
    // luaD_seterrorobj copied the raised object to oldtop, i.e. the stack top.
    size_t elen = 0;
    const char* e = tol(L, -1, &elen);
    if (e && elen && vq_readable(e, (u32)elen)) {
      SetLuaErr(o, "runtime error: ", e, (u32)elen);
    } else {
      char b[64];
      HexStatus(b, sizeof(b), status);
      SetErr(o, "internal", b);
    }
    RestoreTop(L, top0);
    return false;
  }
  o->ok = true;
  CopyResult(tol, L, o);
  RestoreTop(L, top0);
  return true;
}
static bool RunScript(const char* script, u32 len, ExecOutcome* o) {
  void* L = (void*)(uintptr_t)g_luaState;
  if (!StateValid(g_luaState, 0)) {
    SetErr(o, "executor_not_ready", "lua_state_unreadable: top/base do not validate");
    return false;
  }
  PFN_newthread newthread = (PFN_newthread)(uintptr_t)g_fn[IDX_NEWTHREAD];
  PFN_load load = (PFN_load)(uintptr_t)g_fn[IDX_LOAD];
  PFN_pcall pcall = (PFN_pcall)(uintptr_t)g_fn[IDX_PCALL];
  PFN_tolstring tol = (PFN_tolstring)(uintptr_t)g_fn[IDX_TOLSTRING];
  PFN_pushcclosure pushc = (PFN_pushcclosure)(uintptr_t)g_fn[IDX_PUSHCCLOSURE];
  PFN_setglobal setg = (PFN_setglobal)(uintptr_t)g_fn[IDX_SETGLOBAL];
  PFN_dcall dcall = (PFN_dcall)(uintptr_t)g_fn[IDX_DCALL];
  PFN_rawrun rawrun = (PFN_rawrun)(uintptr_t)g_fn[IDX_RAWRUN];
  // gettop/settop are not required: computed from the state when absent.
  bool fullPath = newthread && load && pcall && tol && pushc && setg;
  bool rawPath = load && tol && dcall && rawrun;
  if (!fullPath && !rawPath) {
    SetErr(o, "executor_not_ready", "required Luau functions are not resolved");
    return false;
  }
  if (!fullPath) {
    log_add("warn", "exec: reduced path (rawrunprotected + luaD_call), print is not captured");
    return RunScriptRaw(load, tol, dcall, rawrun, script, len, o);
  }
  if (!g_hooksInstalled) {
    pushc(L, &PrintHook, 0);
    setg(L, "print");
    pushc(L, &WarnHook, 0);
    setg(L, "warn");
    g_hooksInstalled = true;
  }
  int top0 = LuaTop(L);
  if (top0 < 0) {
    SetErr(o, "executor_not_ready", "lua_state_unreadable: cannot compute gettop");
    return false;
  }
  void* T = newthread(L);
  if (!T) {
    SetErr(o, "executor_not_ready", "lua_newthread returned NULL");
    return false;
  }
  if (!StateValid((u64)(uintptr_t)T, 0)) {
    SetErr(o, "executor_not_ready", "lua_state_unreadable: new thread state is bogus");
    RestoreTop(L, top0);
    return false;
  }
  int st = load(T, "=bloxagent", script, len, 0);
  if (st != 0) {
    size_t elen = 0;
    const char* e = tol(T, -1, &elen);
    if (e && vq_readable(e, (u32)elen)) SetLuaErr(o, "luau_load failed: ", e, (u32)elen);
    else SetErr(o, "internal", "luau_load failed (no error message)");
    RestoreTop(L, top0);
    return false;
  }
  int pr = pcall(T, 0, -1, 0);
  if (pr != 0) {
    size_t elen = 0;
    const char* e = tol(T, -1, &elen);
    if (e && vq_readable(e, (u32)elen)) SetLuaErr(o, "runtime error: ", e, (u32)elen);
    else SetErr(o, "internal", "script raised an error (no message)");
    RestoreTop(L, top0);
    return false;
  }
  o->ok = true;
  o->hasResult = false;
  int t = LuaTop(T);
  if (t >= 1) {
    size_t rlen = 0;
    const char* r = tol(T, -1, &rlen);
    if (r && rlen > 0 && vq_readable(r, (u32)rlen)) {
      u32 n = (u32)rlen;
      if (n > sizeof(o->result) - 1) n = (u32)sizeof(o->result) - 1;
      for (u32 i = 0; i < n; i++) o->result[i] = r[i];
      o->result[n] = 0;
      o->hasResult = true;
    }
  }
  RestoreTop(L, top0);
  return true;
}

static DWORD WINAPI ExecWorker(void* param) {
  ExecSlot* s = (ExecSlot*)param;
  u32 t0 = GetTickCount();
  RunScript(s->script ? s->script : "", s->scriptLen, s->out);
  s->durationMs = GetTickCount() - t0;
  if (s->out) s->out->durationMs = s->durationMs;
  if (s->script) { pfree(s->script); s->script = 0; }
  InterlockedExchange(&s->running, 0);
  if (s->ev) SetEvent(s->ev);
  if (s->thread) CloseHandle(s->thread);
  return 0;
}

void ex_init() {
  if (!g_slot.ev) g_slot.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
}

bool ex_run_script(const char* script, u32 len, u32 timeoutMs, ExecOutcome* out) {
  pmemset(out, 0, sizeof(ExecOutcome));
  ex_refresh(false);
  if (!g_ready) {
    char detail[128];
    pstrcopy(detail, sizeof(detail), g_reason[0] ? g_reason : "not ready");
    SetErr(out, "executor_not_ready", detail);
    return false;
  }
  // lua_gettop/lua_settop are deliberately absent from this list: they are
  // computed from lua_State in the payload.
  bool fullReady = g_fn[IDX_LOAD] && g_fn[IDX_NEWTHREAD] && g_fn[IDX_PCALL] && g_fn[IDX_TOLSTRING] &&
                   g_fn[IDX_PUSHCCLOSURE] && g_fn[IDX_SETGLOBAL];
  bool rawReady = g_fn[IDX_LOAD] && g_fn[IDX_TOLSTRING] && g_fn[IDX_DCALL] && g_fn[IDX_RAWRUN];
  if (!fullReady && !rawReady) {
    SetErr(out, "executor_not_ready", "required Luau functions are not resolved");
    return false;
  }
  if (InterlockedCompareExchange(&g_slot.running, 1, 0) != 0) {
    out->busy = true;
    SetErr(out, "busy", "script already running");
    return false;
  }
  if (!g_slot.ev) g_slot.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (!g_slot.ev) {
    InterlockedExchange(&g_slot.running, 0);
    SetErr(out, "internal", "CreateEvent failed");
    return false;
  }
  if (!g_outcome) g_outcome = (ExecOutcome*)palloc((u32)sizeof(ExecOutcome));
  if (!g_outcome) {
    InterlockedExchange(&g_slot.running, 0);
    SetErr(out, "internal", "allocation failed");
    return false;
  }
  pmemset(g_outcome, 0, sizeof(ExecOutcome));
  char* copy = (char*)palloc(len + 1);
  if (!copy) {
    InterlockedExchange(&g_slot.running, 0);
    SetErr(out, "internal", "allocation failed");
    return false;
  }
  pmemcpy(copy, script, len);
  copy[len] = 0;
  g_slot.script = copy;
  g_slot.scriptLen = len;
  g_slot.out = g_outcome;
  g_slot.durationMs = 0;
  ResetEvent(g_slot.ev);
  HANDLE th = CreateThread(NULL, 0, ExecWorker, &g_slot, CREATE_SUSPENDED, NULL);
  if (!th) {
    g_slot.script = 0;
    pfree(copy);
    InterlockedExchange(&g_slot.running, 0);
    SetErr(out, "internal", "CreateThread failed");
    return false;
  }
  g_slot.thread = th;
  ResumeThread(th);
  DWORD wait = WaitForSingleObject(g_slot.ev, timeoutMs ? timeoutMs : 15000);
  if (wait == WAIT_TIMEOUT) {
    out->timeout = true;
    out->durationMs = timeoutMs;
    pstrcopy(out->error, sizeof(out->error), "timeout: script still running");
    return false;
  }
  pmemcpy(out, g_outcome, (u32)sizeof(ExecOutcome));
  out->durationMs = g_slot.durationMs;
  return out->ok;
}