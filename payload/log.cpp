// BloxAgent payload - 512 line ring log.
#include "agent.h"

static void FlogCatW(wchar_t* dst, u32 cap, const wchar_t* src);

// ------------------------------------------------------- persistent console file
// A one-shot payload starts from zero on every request, so the ring log alone would show
// nothing but the boot line. Every line is appended to console.<pid>.log and 'console'
// is served from that file, which keeps the agent's console stable across requests.
static wchar_t g_conPath[1024];
static bool g_conPathReady;

static void ConBuildPath() {
  wchar_t dir[1024];
  DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, 1024);
  if (n == 0 || n >= 1024) return;
  dir[1023] = 0;
  FlogCatW(dir, 1024, L"\\BloxAgent\\console.");
  char pidbuf[24];
  put_dec(pidbuf, (u64)GetCurrentProcessId());
  wchar_t wpid[24];
  u32 i = 0;
  for (; pidbuf[i] && i < 20; i++) wpid[i] = (wchar_t)pidbuf[i];
  wpid[i] = 0;
  FlogCatW(dir, 1024, wpid);
  FlogCatW(dir, 1024, L".log");
  for (u32 k = 0; k < 1024; k++) {
    g_conPath[k] = dir[k];
    if (!dir[k]) break;
  }
  g_conPath[1023] = 0;
  g_conPathReady = true;
}

static u32 ConEscape(char* dst, u32 cap, const char* src) {
  u32 n = 0;
  if (!src) return 0;
  for (u32 i = 0; src[i] && n + 7 < cap; i++) {
    unsigned char c = (unsigned char)src[i];
    if (c == '"' || c == '\\') {
      dst[n++] = '\\';
      dst[n++] = (char)c;
    } else if (c == '\n') {
      dst[n++] = '\\'; dst[n++] = 'n';
    } else if (c == '\r') {
      dst[n++] = '\\'; dst[n++] = 'r';
    } else if (c < 0x20) {
      const char* hex = "0123456789abcdef";
      dst[n++] = '\\'; dst[n++] = 'u'; dst[n++] = '0'; dst[n++] = '0';
      dst[n++] = hex[(c >> 4) & 0xF];
      dst[n++] = hex[c & 0xF];
    } else {
      dst[n++] = (char)c;
    }
  }
  return n;
}

static void ConAppend(const char* level, const char* text, u64 t) {
  if (!g_conPathReady) {
    ConBuildPath();
    if (!g_conPathReady) return;
  }
  HANDLE h = CreateFileW(g_conPath, FILE_APPEND_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                         OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) return;
  char line[2 * BLOX_LOG_TEXT + 64];
  u32 n = 0;
  line[n++] = '{'; line[n++] = '"'; line[n++] = 't'; line[n++] = '"'; line[n++] = ':';
  char num[24];
  put_dec(num, t);
  for (u32 i = 0; num[i] && n < sizeof(line) - 8; i++) line[n++] = num[i];
  line[n++] = ','; line[n++] = '"';
  const char* lv = "level";
  for (u32 i = 0; lv[i]; i++) line[n++] = lv[i];
  line[n++] = '"'; line[n++] = ':'; line[n++] = '"';
  n += ConEscape(line + n, (u32)sizeof(line) - n - 8, level);
  line[n++] = '"'; line[n++] = ','; line[n++] = '"';
  const char* tx = "text";
  for (u32 i = 0; tx[i]; i++) line[n++] = tx[i];
  line[n++] = '"'; line[n++] = ':'; line[n++] = '"';
  n += ConEscape(line + n, (u32)sizeof(line) - n - 8, text);
  line[n++] = '"'; line[n++] = '}'; line[n++] = '\n';
  DWORD wrote = 0;
  WriteFile(h, line, n, &wrote, NULL);
  CloseHandle(h);
}


static LogLine* g_lines;
static CRITICAL_SECTION g_cs;
static bool g_csReady;
static int g_count;
static int g_head;
static u32 g_total;

void log_init() {
  if (g_lines) return;
  g_lines = (LogLine*)palloc((u32)sizeof(LogLine) * BLOX_LOG_LINES);
  if (!g_lines) return;
  InitializeCriticalSection(&g_cs);
  g_csReady = true;
  g_count = 0;
  g_head = 0;
  g_total = 0;
}

void log_addn(const char* level, const char* text, u32 n) {
  if (!g_lines) log_init();
  if (!g_lines) return;
  if (!g_csReady) return;
  EnterCriticalSection(&g_cs);
  LogLine* line = &g_lines[g_head];
  u32 lvl = 0;
  if (level) {
    while (level[lvl] && lvl < sizeof(line->level) - 1) { line->level[lvl] = level[lvl]; lvl++; }
  }
  line->level[lvl] = 0;
  u32 copy = n;
  if (text && copy > BLOX_LOG_TEXT - 1) copy = BLOX_LOG_TEXT - 1;
  for (u32 i = 0; text && i < copy; i++) line->text[i] = text[i];
  line->text[text ? copy : 0] = 0;
  line->t = GetTickCount64();
  g_head = (g_head + 1) % BLOX_LOG_LINES;
  if (g_count < BLOX_LOG_LINES) g_count++;
  g_total++;
  u64 now = line->t;
  LeaveCriticalSection(&g_cs);
  ConAppend(level, text, now);
}

void log_add(const char* level, const char* text) {
  log_addn(level, text, text ? pstrlen(text) : 0);
}

int log_count() {
  return g_count;
}

// Reads the tail of the persistent console file. Returns false when the file is missing,
// in which case log_dump falls back to the in-memory ring.
static bool ConDump(OutBuf* b, int limit) {
  if (!g_conPathReady) {
    ConBuildPath();
    if (!g_conPathReady) return false;
  }
  HANDLE h = CreateFileW(g_conPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE |
                         FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER sz;
  sz.QuadPart = 0;
  if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (4ll * 1024 * 1024)) {
    CloseHandle(h);
    return false;
  }
  u32 size = (u32)sz.QuadPart;
  char* mem = (char*)palloc(size + 1);
  if (!mem) { CloseHandle(h); return false; }
  DWORD got = 0;
  bool ok = ReadFile(h, mem, size, &got, NULL) && got == size;
  CloseHandle(h);
  if (!ok) { pfree(mem); return false; }
  mem[size] = 0;
  // Collect the offsets of the last 'limit' complete lines.
  static u32 starts[BLOX_LOG_LINES];
  int have = 0;
  u32 lineStart = 0;
  for (u32 i = 0; i <= size; i++) {
    if (i == size || mem[i] == '\n') {
      if (i > lineStart) {
        starts[have % BLOX_LOG_LINES] = lineStart;
        have++;
      }
      lineStart = i + 1;
    }
  }
  int n = have < limit ? have : limit;
  out_lit(b, "[");
  for (int k = n; k > 0; k--) {
    u32 idx = (have - k) % BLOX_LOG_LINES;
    u32 off = starts[idx];
    u32 end = off;
    while (mem[end] && mem[end] != '\n') end++;
    if (k != n) out_lit(b, ",");
    mem[end] = 0;
    out_raw(b, mem + off, end - off);
  }
  out_lit(b, "]");
  pfree(mem);
  return true;
}

void log_dump(OutBuf* b, int limit) {
  if (limit < 0) limit = 0;
  if (limit > BLOX_LOG_LINES) limit = BLOX_LOG_LINES;
  if (ConDump(b, limit)) return;
  if (!g_lines) { out_lit(b, "[]"); return; }
  out_lit(b, "[");
  int n = 0;
  if (g_csReady) EnterCriticalSection(&g_cs);
  n = g_count;
  if (n > limit) n = limit;
  int start = (g_head - n + BLOX_LOG_LINES * 2) % BLOX_LOG_LINES;
  for (int i = 0; i < n; i++) {
    LogLine* line = &g_lines[(start + i) % BLOX_LOG_LINES];
    if (i) out_lit(b, ",");
    out_lit(b, "{\"t\":");
    out_u64(b, line->t);
    out_lit(b, ",\"level\":");
    out_cstr(b, line->level);
    out_lit(b, ",\"text\":");
    out_cstr(b, line->text);
    out_lit(b, "}");
  }
  if (g_csReady) LeaveCriticalSection(&g_cs);
  out_lit(b, "]");
}


// ---------------------------------------------------------------- stage file
// A manual-mapped payload has no console and its ring log is unreachable until
// the pipe answers. When the agent thread never reaches pipe_start() there is
// nothing left to inspect, so every stage also goes to
// %LOCALAPPDATA%\BloxAgent\inject.log. Everything is CreateFileW with a checked
// handle: a sandboxed or read-only profile must not turn logging into a crash.
#define FLOG_MAX_BYTES 65536u

static wchar_t g_flogPath[1024];
static bool g_flogPathReady;

static void FlogCatW(wchar_t* dst, u32 cap, const wchar_t* src) {
  u32 n = 0;
  while (n < cap && dst[n]) n++;
  u32 i = 0;
  while (src[i] && n + 1 < cap) dst[n++] = src[i++];
  dst[n] = 0;
}

static void FlogBuildPath() {
  wchar_t dir[1024];
  DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, 1024);
  if (n == 0 || n >= 1024) return;
  dir[1023] = 0;
  FlogCatW(dir, 1024, L"\\BloxAgent");
  CreateDirectoryW(dir, NULL);
  FlogCatW(dir, 1024, L"\\inject.log");
  for (u32 i = 0; i < 1024; i++) {
    g_flogPath[i] = dir[i];
    if (!dir[i]) break;
  }
  g_flogPath[1023] = 0;
  g_flogPathReady = true;
}

static HANDLE FlogOpen() {
  if (!g_flogPathReady) {
    FlogBuildPath();
    if (!g_flogPathReady) return INVALID_HANDLE_VALUE;
  }
  return CreateFileW(g_flogPath, FILE_APPEND_DATA,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                     OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
}

void flog_stage(const char* text) {
  HANDLE h = FlogOpen();
  if (h == INVALID_HANDLE_VALUE) return;
  LARGE_INTEGER size;
  size.QuadPart = 0;
  if (GetFileSizeEx(h, &size) && (u64)size.QuadPart >= (u64)FLOG_MAX_BYTES) {
    CloseHandle(h);
    HANDLE t = CreateFileW(g_flogPath, GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (t == INVALID_HANDLE_VALUE) return;
    SetFilePointer(t, 0, NULL, FILE_BEGIN);
    SetEndOfFile(t);
    CloseHandle(t);
    h = FlogOpen();
    if (h == INVALID_HANDLE_VALUE) return;
  }
  char line[256];
  u32 pos = 0;
  line[pos++] = '[';
  line[pos++] = 'p';
  line[pos++] = 'i';
  line[pos++] = 'd';
  line[pos++] = '=';
  pos += put_dec(line + pos, (u64)GetCurrentProcessId());
  line[pos++] = ' ';
  line[pos++] = 't';
  line[pos++] = 'i';
  line[pos++] = 'd';
  line[pos++] = '=';
  pos += put_dec(line + pos, (u64)GetCurrentThreadId());
  line[pos++] = ' ';
  line[pos++] = 'm';
  line[pos++] = 's';
  line[pos++] = '=';
  pos += put_dec(line + pos, GetTickCount64());
  line[pos++] = ']';
  line[pos++] = ' ';
  line[pos] = 0;
  pstrcopy(line + pos, sizeof(line) - pos, text ? text : "?");
  pstrcat(line, sizeof(line), "\r\n");
  DWORD written = 0;
  WriteFile(h, line, pstrlen(line), &written, NULL);
  CloseHandle(h);
}

void log_clear() {
  if (!g_csReady) return;
  if (g_lines) {
    EnterCriticalSection(&g_cs);
    g_count = 0;
    g_head = 0;
    g_total = 0;
    LeaveCriticalSection(&g_cs);
  }
  if (!g_conPathReady) ConBuildPath();
  if (g_conPathReady) {
    HANDLE h = CreateFileW(g_conPath, GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
  }
}