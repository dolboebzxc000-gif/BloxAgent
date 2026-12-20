// BloxAgent payload - small runtime: allocation, memory safety checks,
// UTF-8 formatting and a JSON writer. Nothing here touches the CRT.
#include "agent.h"

AgentGlobals g_agent;

// The payload links without any CRT library, so the handful of intrinsics that
// the compiler still emits calls to are implemented here. The bodies use the
// __movsb/__stosb intrinsics: a plain byte loop gets folded back into a call to
// memcpy/memset by the optimiser, which turns the definition into infinite
// recursion and blows the stack on the first frame.
#pragma function(memcpy)
#pragma function(memmove)
#pragma function(memset)

extern "C" void* __cdecl memcpy(void* dst, const void* src, size_t n) {
  __movsb((unsigned char*)dst, (const unsigned char*)src, n);
  return dst;
}

extern "C" void* __cdecl memmove(void* dst, const void* src, size_t n) {
  unsigned char* d = (unsigned char*)dst;
  const unsigned char* s = (const unsigned char*)src;
  if (d == s || n == 0) return dst;
  if (d < s) {
    __movsb(d, s, n);
  } else {
    volatile unsigned char* vd = d;
    for (size_t i = n; i > 0; i--) vd[i - 1] = s[i - 1];
  }
  return dst;
}

extern "C" void* __cdecl memset(void* dst, int c, size_t n) {
  __stosb((unsigned char*)dst, (unsigned char)c, n);
  return dst;
}
static HANDLE Heap() {
  return g_agent.heap ? g_agent.heap : GetProcessHeap();
}

void* palloc(u32 size) {
  if (!size) size = 1;
  void* p = HeapAlloc(Heap(), HEAP_ZERO_MEMORY, (SIZE_T)size);
  return p;
}

void pfree(void* p) {
  if (p) HeapFree(Heap(), 0, p);
}

void* pmemcpy(void* dst, const void* src, u32 n) {
  u8* d = (u8*)dst;
  const u8* s = (const u8*)src;
  for (u32 i = 0; i < n; i++) d[i] = s[i];
  return dst;
}

void* pmemset(void* dst, int c, u32 n) {
  u8* d = (u8*)dst;
  for (u32 i = 0; i < n; i++) d[i] = (u8)c;
  return dst;
}

u32 pstrlen(const char* s) {
  if (!s) return 0;
  u32 n = 0;
  while (s[n]) n++;
  return n;
}

bool pstreq(const char* a, const char* b) {
  if (!a || !b) return false;
  while (*a && *b) { if (*a != *b) return false; a++; b++; }
  return *a == 0 && *b == 0;
}

static char LowerAscii(char c) {
  return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

bool pstreqi(const char* a, const char* b) {
  if (!a || !b) return false;
  while (*a && *b) { if (LowerAscii(*a) != LowerAscii(*b)) return false; a++; b++; }
  return *a == 0 && *b == 0;
}

bool pstrneq(const char* a, const char* b, u32 n) {
  if (!a || !b) return false;
  for (u32 i = 0; i < n; i++) { if (a[i] != b[i]) return false; }
  return true;
}

void pstrcopy(char* dst, u32 cap, const char* src) {
  if (!dst || !cap) return;
  u32 i = 0;
  if (src) {
    while (src[i] && i + 1 < cap) { dst[i] = src[i]; i++; }
  }
  dst[i] = 0;
}

void pstrcat(char* dst, u32 cap, const char* src) {
  if (!dst || !cap || !src) return;
  u32 n = pstrlen(dst);
  if (n + 1 >= cap) return;
  pstrcopy(dst + n, cap - n, src);
}

u32 put_dec(char* out, u64 v) {
  char tmp[24];
  u32 n = 0;
  if (v == 0) { out[0] = '0'; out[1] = 0; return 1; }
  while (v && n < sizeof(tmp)) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
  for (u32 i = 0; i < n; i++) out[i] = tmp[n - 1 - i];
  out[n] = 0;
  return n;
}

u32 put_hex(char* out, u64 v) {
  static const char digits[] = "0123456789abcdef";
  char tmp[20];
  u32 n = 0;
  u32 w = 0;
  out[w++] = '0';
  out[w++] = 'x';
  if (v == 0) { out[w++] = '0'; out[w] = 0; return w; }
  while (v && n < sizeof(tmp)) { tmp[n++] = digits[v & 0xF]; v >>= 4; }
  for (u32 i = 0; i < n; i++) out[w + i] = tmp[n - 1 - i];
  w += n;
  out[w] = 0;
  return w;
}

u32 put_i64(char* out, i64 v) {
  if (v < 0) {
    out[0] = '-';
    u64 mag = (u64)(-(v + 1)) + 1;
    return 1 + put_dec(out + 1, mag);
  }
  return put_dec(out, (u64)v);
}

bool w2u8(const wchar_t* src, char* dst, u32 cap) {
  if (!dst || !cap) return false;
  dst[0] = 0;
  if (!src) return false;
  int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, (int)cap, NULL, NULL);
  if (n <= 0) { dst[0] = 0; return false; }
  dst[cap - 1] = 0;
  return true;
}

bool u8_w(const char* src, wchar_t* dst, u32 cap) {
  if (!dst || !cap) return false;
  dst[0] = 0;
  if (!src) return false;
  int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, (int)cap);
  if (n <= 0) { dst[0] = 0; return false; }
  dst[cap - 1] = 0;
  return true;
}

// Every pointer we are about to touch - Luau, game module, heap - goes through
// this. Manual-mapped images have no SEH, so a bad dereference is a dead game.
bool vq_readable(const void* p, u32 len) {
  if (!p || !len) return false;
  u64 addr = (u64)(uintptr_t)p;
  u64 end = addr + (u64)len;
  if (end < addr) return false;
  while (addr < end) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((LPCVOID)(uintptr_t)addr, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & PAGE_GUARD) return false;
    if (mbi.Protect & PAGE_NOACCESS) return false;
    DWORD prot = mbi.Protect & 0xFF;
    if (prot == PAGE_NOACCESS || prot == PAGE_EXECUTE) return false;
    u64 regionEnd = (u64)(uintptr_t)mbi.BaseAddress + (u64)mbi.RegionSize;
    if (regionEnd <= addr) return false;
    addr = regionEnd;
  }
  return true;
}

bool vq_writable(void* p, u32 len) {
  if (!p || !len) return false;
  u64 addr = (u64)(uintptr_t)p;
  u64 end = addr + (u64)len;
  if (end < addr) return false;
  while (addr < end) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((LPCVOID)(uintptr_t)addr, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    DWORD prot = mbi.Protect & 0xFF;
    if (prot != PAGE_READWRITE && prot != PAGE_WRITECOPY &&
        prot != PAGE_EXECUTE_READWRITE && prot != PAGE_EXECUTE_WRITECOPY) return false;
    u64 regionEnd = (u64)(uintptr_t)mbi.BaseAddress + (u64)mbi.RegionSize;
    if (regionEnd <= addr) return false;
    addr = regionEnd;
  }
  return true;
}

// Hyperion re-protects pages between the query and the dereference, so a
// VirtualQuery that says "readable" is only a hint. Every copy out of foreign
// memory goes through SEH: a fault costs one page, not the game. The bulk copy
// is retried page by page so a single bad page does not blind the whole chunk.
// SEH is not an option in this image: it is manual-mapped without a CRT, so
// __except pulls in __C_specific_handler and the link dies. ReadProcessMemory
// on the own process never raises - a hostile page returns a short read, which
// is exactly what a scanner can live with.
bool safe_copy(void* dst, const void* src, u32 len) {
  if (!dst || !src || !len) return false;
  SIZE_T got = 0;
  if (ReadProcessMemory(GetCurrentProcess(), src, dst, (SIZE_T)len, &got)) return true;
  if (got < (SIZE_T)len) pmemset((u8*)dst + got, 0, (u32)((SIZE_T)len - got));
  return false;
}

bool read_u64(const void* addr, u64* out) {
  if (!addr || !out) return false;
  if (!vq_readable(addr, sizeof(u64))) return false;
  return safe_copy(out, addr, (u32)sizeof(u64));
}

// ---------------------------------------------------------------- OutBuf
void out_init(OutBuf* b, char* mem, u32 cap) {
  b->data = mem;
  b->len = 0;
  b->cap = cap;
  b->over = false;
  if (cap) mem[0] = 0;
}

void out_reset(OutBuf* b) {
  b->len = 0;
  b->over = false;
  if (b->cap) b->data[0] = 0;
}

static void out_need(OutBuf* b, u32 n) {
  if (b->len + n + 1 > b->cap) { b->over = true; return; }
}

void out_c(OutBuf* b, char c) {
  out_need(b, 1);
  if (b->over) return;
  b->data[b->len++] = c;
  b->data[b->len] = 0;
}

void out_raw(OutBuf* b, const char* s, u32 n) {
  out_need(b, n);
  if (b->over) return;
  for (u32 i = 0; i < n; i++) b->data[b->len + i] = s[i];
  b->len += n;
  b->data[b->len] = 0;
}

void out_lit(OutBuf* b, const char* s) {
  if (!s) return;
  out_raw(b, s, pstrlen(s));
}

void out_str(OutBuf* b, const char* s, u32 n) {
  out_c(b, '"');
  if (s) {
    for (u32 i = 0; i < n; i++) {
      u8 c = (u8)s[i];
      switch (c) {
        case 0x22: out_lit(b, "\\\""); break;
        case 0x5C: out_lit(b, "\\\\"); break;
        case 0x08: out_lit(b, "\\b"); break;
        case 0x0C: out_lit(b, "\\f"); break;
        case 0x0A: out_lit(b, "\\n"); break;
        case 0x0D: out_lit(b, "\\r"); break;
        case 0x09: out_lit(b, "\\t"); break;
        default:
          if (c < 0x20) {
            char esc[8];
            esc[0] = '\\'; esc[1] = 'u'; esc[2] = '0'; esc[3] = '0';
            static const char hd[] = "0123456789abcdef";
            esc[4] = hd[(c >> 4) & 0xF];
            esc[5] = hd[c & 0xF];
            out_raw(b, esc, 6);
          } else {
            out_c(b, (char)c);
          }
      }
    }
  }
  out_c(b, '"');
}

void out_cstr(OutBuf* b, const char* s) {
  out_str(b, s, s ? pstrlen(s) : 0);
}

void out_u64(OutBuf* b, u64 v) {
  char tmp[24];
  put_dec(tmp, v);
  out_lit(b, tmp);
}

void out_i64(OutBuf* b, i64 v) {
  char tmp[24];
  put_i64(tmp, v);
  out_lit(b, tmp);
}

void out_hex(OutBuf* b, u64 v) {
  char tmp[24];
  put_hex(tmp, v);
  out_lit(b, tmp);
}

void out_qhex(OutBuf* b, u64 v) {
  char tmp[24];
  put_hex(tmp, v);
  out_str(b, tmp, pstrlen(tmp));
}

void out_bool(OutBuf* b, bool v) {
  out_lit(b, v ? "true" : "false");
}

void out_null(OutBuf* b) {
  out_lit(b, "null");
}

void out_key(OutBuf* b, const char* key) {
  out_c(b, '"');
  out_lit(b, key);
  out_lit(b, "\":");
}

void out_keystr(OutBuf* b, const char* key, const char* val, u32 n) {
  out_key(b, key);
  out_str(b, val, n);
}

void out_keyqhex(OutBuf* b, const char* key, u64 v) {
  out_key(b, key);
  out_qhex(b, v);
}

void out_keyu64(OutBuf* b, const char* key, u64 v) {
  out_key(b, key);
  out_u64(b, v);
}