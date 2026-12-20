// BloxAgent payload - shared declarations.
// No STL, no exceptions, no static constructors: this image is manual-mapped
// and CRT initialisation never runs.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

#define BLOX_VERSION "1.0.0"
#define BLOX_LOG_LINES 512
#define BLOX_LOG_TEXT 1024
#define BLOX_MAX_FRAME (16u * 1024u * 1024u)
#define BLOX_CAPTURE_LINES 64
#define BLOX_MAX_PATTERNS 16
#define BLOX_PATTERN_MAX 512
#define BLOX_NAME_MAX 64

struct AgentGlobals {
  HMODULE hSelf;
  DWORD pid;
  u64 startTick;
  volatile LONG stopFlag;
  volatile LONG initialized;
  HANDLE heap;
};
extern AgentGlobals g_agent;

// ---------------------------------------------------------------- util.cpp
void* palloc(u32 size);
void pfree(void* p);

void* pmemcpy(void* dst, const void* src, u32 n);
bool safe_copy(void* dst, const void* src, u32 len);
void* pmemset(void* dst, int c, u32 n);
u32 pstrlen(const char* s);
bool pstreq(const char* a, const char* b);
bool pstreqi(const char* a, const char* b);
bool pstrneq(const char* a, const char* b, u32 n);
void pstrcopy(char* dst, u32 cap, const char* src);
void pstrcat(char* dst, u32 cap, const char* src);
u32 put_dec(char* out, u64 v);
u32 put_hex(char* out, u64 v);
u32 put_i64(char* out, i64 v);
bool w2u8(const wchar_t* src, char* dst, u32 cap);
bool u8_w(const char* src, wchar_t* dst, u32 cap);

bool vq_readable(const void* p, u32 len);
bool vq_writable(void* p, u32 len);
bool read_u64(const void* addr, u64* out);

struct OutBuf {
  char* data;
  u32 len;
  u32 cap;
  bool over;
};
void out_init(OutBuf* b, char* mem, u32 cap);
void out_reset(OutBuf* b);
void out_c(OutBuf* b, char c);
void out_raw(OutBuf* b, const char* s, u32 n);
void out_lit(OutBuf* b, const char* s);
void out_str(OutBuf* b, const char* s, u32 n);
void out_cstr(OutBuf* b, const char* s);
void out_u64(OutBuf* b, u64 v);
void out_i64(OutBuf* b, i64 v);
void out_hex(OutBuf* b, u64 v);
void out_qhex(OutBuf* b, u64 v);
void out_bool(OutBuf* b, bool v);
void out_null(OutBuf* b);
void out_key(OutBuf* b, const char* key);
void out_keystr(OutBuf* b, const char* key, const char* val, u32 n);
void out_keyqhex(OutBuf* b, const char* key, u64 v);
void out_keyu64(OutBuf* b, const char* key, u64 v);

// ---------------------------------------------------------------- json.cpp
#define JSON_MAX_DEPTH 48
#define JSON_BLOCK 8192

enum JsonType { JT_NULL = 0, JT_BOOL = 1, JT_NUM = 2, JT_STR = 3, JT_ARR = 4, JT_OBJ = 5 };

struct JsonNode {
  int type;
  bool bval;
  i64 ival;
  const char* sval;
  u32 slen;
  const char* key;
  u32 klen;
  JsonNode* child;
  JsonNode* next;
};

struct JsonBlock {
  JsonBlock* next;
  u32 used;
  u32 cap;
};

struct JsonArena {
  JsonBlock* blocks;
  JsonNode* root;
  bool failed;
};

void json_arena_init(JsonArena* a);
void json_arena_free(JsonArena* a);
void* json_alloc(JsonArena* a, u32 n);
JsonNode* json_parse(const char* text, u32 len, JsonArena* arena);
const JsonNode* json_get(const JsonNode* obj, const char* key);
const char* json_str(const JsonNode* n, u32* len);
i64 json_int(const JsonNode* n, i64 def);
bool json_bool(const JsonNode* n, bool def);

// ---------------------------------------------------------------- log.cpp
struct LogLine {
  u64 t;
  char level[8];
  char text[BLOX_LOG_TEXT];
};

void log_init();
void log_add(const char* level, const char* text);
void log_addn(const char* level, const char* text, u32 n);
void log_dump(OutBuf* b, int limit);
void log_clear();
int log_count();
// Stage trace to %LOCALAPPDATA%\BloxAgent\inject.log: the only channel that
// survives a thread which never reaches the pipe server.
void flog_stage(const char* text);

// ---------------------------------------------------------------- executor.cpp
void ex_init();
void ex_dump(OutBuf* b, bool rescan);
bool ex_ready();
bool ex_game_dump(OutBuf* b);
void ex_set_entry(u64 rip, u64 rsp);
void modules_dump(OutBuf* b);

struct ExecOutcome {
  bool ok;
  bool timeout;
  bool busy;
  char error[512];
  bool hasResult;
  char result[2048];
  int outCount;
  char output[BLOX_CAPTURE_LINES][BLOX_LOG_TEXT];
  u32 durationMs;
};

bool ex_run_script(const char* script, u32 len, u32 timeoutMs, ExecOutcome* out);

// ---------------------------------------------------------------- dllmain.cpp
// Регистрирует .pdata вручную отображённой копии: без этого ни __try/__except внутри
// payload'а, ни раскрутка стека не работают, и любая ошибка чтения валит весь клиент.
void seh_init(void* base);

// ---------------------------------------------------------------- pipe.cpp
bool pipe_start();
bool pipe_serve_once();
