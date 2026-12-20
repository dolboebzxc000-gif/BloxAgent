// BloxAgent payload - named pipe server and command dispatch.
//
// Frame: 4 byte little-endian uint32 body length, then UTF-8 JSON.
// One response per request, id copied from the request.
#include "agent.h"

#define OUT_CAP (512 * 1024)

static char g_pipeName[128];
// Request id of the frame being answered; the overflow path still has to echo it.
static i64 g_replyId;

static bool WriteAll(HANDLE h, const char* buf, u32 len) {
  u32 off = 0;
  while (off < len) {
    DWORD w = 0;
    if (!WriteFile(h, buf + off, len - off, &w, NULL)) return false;
    if (w == 0) return false;
    off += w;
  }
  return true;
}

static bool ReadAll(HANDLE h, char* buf, u32 len) {
  u32 off = 0;
  while (off < len) {
    DWORD r = 0;
    if (!ReadFile(h, buf + off, len - off, &r, NULL)) return false;
    if (r == 0) return false;
    off += r;
  }
  return true;
}

static bool SendFrame(HANDLE h, OutBuf* b) {
  if (b->over) {
    // Response would not fit: replace with a hard error frame, keeping the id.
    out_reset(b);
    out_lit(b, "{\"id\":");
    out_i64(b, g_replyId);
    out_lit(b, ",\"ok\":false,\"error\":\"internal: response too large\"}");
  }
  u32 n = b->len;
  char hdr[4];
  hdr[0] = (char)(n & 0xFF);
  hdr[1] = (char)((n >> 8) & 0xFF);
  hdr[2] = (char)((n >> 16) & 0xFF);
  hdr[3] = (char)((n >> 24) & 0xFF);
  bool ok = WriteAll(h, hdr, 4);
  if (ok && n) ok = WriteAll(h, b->data, n);
  return ok;
}

static void EmitRawError(OutBuf* b, i64 id, const char* errtext, const char* stage) {
  out_reset(b);
  out_lit(b, "{\"id\":");
  out_i64(b, id);
  out_lit(b, ",\"ok\":false,\"error\":");
  out_cstr(b, errtext ? errtext : "internal: unknown error");
  if (stage) {
    out_lit(b, ",\"stage\":");
    out_cstr(b, stage);
  }
  out_lit(b, "}");
}

static void EmitError(OutBuf* b, i64 id, const char* code, const char* text, const char* stage) {
  char buf[512];
  buf[0] = 0;
  pstrcat(buf, sizeof(buf), code ? code : "internal");
  pstrcat(buf, sizeof(buf), ": ");
  pstrcat(buf, sizeof(buf), text ? text : "error");
  EmitRawError(b, id, buf, stage);
}

static void EmitHead(OutBuf* b, i64 id) {
  out_reset(b);
  out_lit(b, "{\"id\":");
  out_i64(b, id);
  out_lit(b, ",\"ok\":true");
}

static void CmdPing(OutBuf* b, i64 id) {
  EmitHead(b, id);
  out_lit(b, ",\"pong\":true,\"pid\":");
  out_u64(b, (u64)g_agent.pid);
  out_lit(b, ",\"version\":");
  out_cstr(b, BLOX_VERSION);
  out_lit(b, ",\"arch\":\"x64\",\"uptime_ms\":");
  out_u64(b, GetTickCount64() - g_agent.startTick);
  out_lit(b, "}");
}

static void CmdState(OutBuf* b, i64 id) {
  EmitHead(b, id);
  out_lit(b, ",\"pid\":");
  out_u64(b, (u64)g_agent.pid);
  out_lit(b, ",\"version\":");
  out_cstr(b, BLOX_VERSION);
  out_lit(b, ",\"uptime_ms\":");
  out_u64(b, GetTickCount64() - g_agent.startTick);
  out_lit(b, ",\"modules\":");
  modules_dump(b);
  out_lit(b, ",\"game\":");
  bool found = ex_game_dump(b);
  out_lit(b, ",\"module_found\":");
  out_bool(b, found);
  out_lit(b, ",\"executor\":");
  ex_dump(b, false);
  out_lit(b, "}");
}

static void CmdExec(OutBuf* b, i64 id, const JsonNode* root) {
  u32 slen = 0;
  const char* script = json_str(json_get(root, "script"), &slen);
  if (!script) {
    EmitError(b, id, "bad_request", "exec requires a script string", "exec");
    return;
  }
  i64 tmo = json_int(json_get(root, "timeout_ms"), 15000);
  u32 timeout = 15000;
  if (tmo >= 1 && tmo <= 120000) timeout = (u32)tmo;
  else if (tmo != 15000) {
    EmitError(b, id, "bad_request", "timeout_ms must be within 1..120000", "exec");
    return;
  }
  ExecOutcome* o = (ExecOutcome*)palloc((u32)sizeof(ExecOutcome));
  if (!o) {
    EmitError(b, id, "internal", "allocation failed", "exec");
    return;
  }
  bool ok = ex_run_script(script, slen, timeout, o);
  if (!ok) {
    EmitRawError(b, id, o->error, "exec");
    pfree(o);
    return;
  }
  EmitHead(b, id);
  out_lit(b, ",\"output\":[");
  for (int i = 0; i < o->outCount; i++) {
    if (i) out_lit(b, ",");
    out_cstr(b, o->output[i]);
  }
  out_lit(b, "],\"result\":");
  if (o->hasResult) out_cstr(b, o->result);
  else out_null(b);
  out_lit(b, ",\"duration_ms\":");
  out_u64(b, (u64)o->durationMs);
  out_lit(b, "}");
  pfree(o);
}

static void CmdConsole(OutBuf* b, i64 id, const JsonNode* root) {
  i64 lim = json_int(json_get(root, "limit"), 200);
  int limit = 200;
  if (lim >= 1 && lim <= BLOX_LOG_LINES) limit = (int)lim;
  else if (lim != 200) {
    EmitError(b, id, "bad_request", "limit must be within 1..512", "console");
    return;
  }
  EmitHead(b, id);
  out_lit(b, ",\"lines\":");
  log_dump(b, limit);
  out_lit(b, "}");
}

static void CmdClear(OutBuf* b, i64 id) {
  log_clear();
  EmitHead(b, id);
  out_lit(b, "}");
}

static void CmdDiagnose(OutBuf* b, i64 id) {
  EmitHead(b, id);
  out_lit(b, ",\"executor\":");
  ex_dump(b, true);
  out_lit(b, "}");
}

static bool HandleFrame(const char* body, u32 len, OutBuf* b) {
  JsonArena a;
  json_arena_init(&a);
  JsonNode* root = json_parse(body, len, &a);
  if (!root || root->type != JT_OBJ) {
    EmitError(b, 0, "bad_request", "malformed json object", "request");
    json_arena_free(&a);
    return false;
  }
  i64 id = json_int(json_get(root, "id"), 0);
  g_replyId = id;
  u32 clen = 0;
  const char* cmd = json_str(json_get(root, "cmd"), &clen);
  if (!cmd || !clen) {
    EmitError(b, id, "bad_request", "missing cmd", "request");
    json_arena_free(&a);
    return false;
  }
  char name[32];
  u32 nc = clen < sizeof(name) - 1 ? clen : (u32)sizeof(name) - 1;
  // A cut in the middle of a UTF-8 sequence would put a lone continuation byte
  // into the reply, and the contract says every frame is valid UTF-8.
  while (nc > 0 && (((u8)cmd[nc] & 0xC0) == 0x80)) nc--;
  for (u32 i = 0; i < nc; i++) name[i] = cmd[i];
  name[nc] = 0;
  bool stop = false;
  if (pstreq(name, "ping")) {
    CmdPing(b, id);
  } else if (pstreq(name, "state")) {
    CmdState(b, id);
  } else if (pstreq(name, "exec")) {
    CmdExec(b, id, root);
  } else if (pstreq(name, "console")) {
    CmdConsole(b, id, root);
  } else if (pstreq(name, "clear")) {
    CmdClear(b, id);
  } else if (pstreq(name, "diagnose")) {
    CmdDiagnose(b, id);
  } else if (pstreq(name, "shutdown")) {
    EmitHead(b, id);
    out_lit(b, "}");
    stop = true;
  } else {
    EmitError(b, id, "unknown_cmd", name, "request");
  }
  json_arena_free(&a);
  return stop;
}

static void BuildPipeName() {
  char pidbuf[24];
  put_dec(pidbuf, (u64)g_agent.pid);
  pstrcopy(g_pipeName, sizeof(g_pipeName), "\\\\.\\pipe\\BloxAgent.");
  pstrcat(g_pipeName, sizeof(g_pipeName), pidbuf);
}

// The agent used to own a thread for its whole life: a hijacked thread never went back to
// its job, and the client killed the process a couple of minutes later (measured: a thread
// parked in Sleep for 200 s is enough). So the server is a timer-queue callback instead -
// a pool thread that exists for this process alone - and every pipe operation is
// non-blocking. No game thread is ever held and nothing is ever frozen.
static HANDLE g_pipe = INVALID_HANDLE_VALUE;
static bool g_connected = false;
static bool g_haveHeader = false;
static u32 g_pendingLen = 0;
static HANDLE g_timer = NULL;
static char g_hdr[4];
static u64 g_stopAt = 0;

// Half a frame that is still arriving. A client writes the header plus a couple of body
// bytes and then kills the handle: those bytes stay in the pipe buffer, so PeekNamedPipe
// keeps reporting them as available and an "avail < pendingLen -> return" loop waits for a
// body that will never come. The instance then stays connected forever and every reconnect
// gets ERROR_PIPE_BUSY (231). The body is drained as it arrives instead - a read that fails
// with ERROR_BROKEN_PIPE/ERROR_PIPE_NOT_CONNECTED or returns zero bytes is the only reliable
// sign that the peer is gone - and a frame that makes no progress at all is dropped after
// PIPE_PARTIAL_MS, which also covers a peer that dies without any error being reported.
#define PIPE_PARTIAL_MS 2000
static char* g_body = NULL;
static u32 g_bodyLen = 0;
static u32 g_bodyGot = 0;
static u64 g_lastProgress = 0;

static void CreatePipeInstance();

static void FreeBody() {
  if (g_body) { pfree(g_body); g_body = NULL; }
  g_bodyLen = 0;
  g_bodyGot = 0;
  g_lastProgress = 0;
}

static void DropClient() {
  flog_stage("pipe-drop");
  FreeBody();
  if (g_pipe != INVALID_HANDLE_VALUE) {
    DisconnectNamedPipe(g_pipe);
    CloseHandle(g_pipe);
    g_pipe = INVALID_HANDLE_VALUE;
  }
  g_connected = false;
  g_haveHeader = false;
  g_pendingLen = 0;
  // Listen again right now: waiting for the next timer tick left a window in which the name
  // existed but no instance was listening, so the reconnect saw ERROR_PIPE_BUSY (231).
  if (!g_agent.stopFlag) CreatePipeInstance();
}

static bool ReadNow(char* dst, u32 n) {
  DWORD got = 0;
  if (!ReadFile(g_pipe, dst, n, &got, NULL)) return false;
  return got == n;
}

static void AgentTickBody() {
  if (g_agent.stopFlag) {
    // Ответ на shutdown уже записан в пайп: закрываем имя с задержкой, иначе клиент
    // получает обрыв раньше, чем дочитает кадр.
    if (g_pipe != INVALID_HANDLE_VALUE && GetTickCount64() - g_stopAt > 200) {
      DisconnectNamedPipe(g_pipe);
      CloseHandle(g_pipe);
      g_pipe = INVALID_HANDLE_VALUE;
      g_connected = false;
      flog_stage("pipe-stop");
    }
    return;
  }
  if (g_pipe == INVALID_HANDLE_VALUE) CreatePipeInstance();
  if (g_pipe == INVALID_HANDLE_VALUE) return;
  if (!g_connected) {
    if (!ConnectNamedPipe(g_pipe, NULL)) {
      DWORD e = GetLastError();
      if (e == ERROR_PIPE_CONNECTED) {
        g_connected = true;
        log_add("info", "client connected");
      } else if (e == ERROR_PIPE_LISTENING) {
        return;  // no client yet
      } else {
        // ERROR_NO_DATA: the client connected and vanished before the call. Leaving this
        // instance in place wedged the name - it is neither listening nor free.
        DropClient();
        return;
      }
    } else {
      g_connected = true;
      log_add("info", "client connected");
    }
    FreeBody();
    flog_stage("pipe-client");
  }
  // A couple of frames per tick at most, so a busy client cannot monopolise the pool thread.
  for (int guard = 0; guard < 4; guard++) {
    DWORD avail = 0;
    if (!PeekNamedPipe(g_pipe, NULL, 0, NULL, &avail, NULL)) {
      DropClient();
      return;
    }

    if (!g_haveHeader) {
      if (avail < 4) return;
      if (!ReadNow(g_hdr, 4)) {
        DropClient();
        return;
      }
      g_pendingLen = static_cast<u32>(static_cast<unsigned char>(g_hdr[0])) |
                     (static_cast<u32>(static_cast<unsigned char>(g_hdr[1])) << 8) |
                     (static_cast<u32>(static_cast<unsigned char>(g_hdr[2])) << 16) |
                     (static_cast<u32>(static_cast<unsigned char>(g_hdr[3])) << 24);
      g_haveHeader = true;
      if (g_pendingLen > 16u * 1024u * 1024u) {
        DropClient();
        return;
      }
      FreeBody();
      g_bodyLen = g_pendingLen;
      g_body = static_cast<char*>(palloc(g_bodyLen + 1));
      if (!g_body) {
        DropClient();
        return;
      }
      g_body[0] = 0;
      g_lastProgress = GetTickCount64();
      avail = avail >= 4 ? avail - 4 : 0;
    }

    // Drain whatever body bytes are buffered. Reading instead of waiting for the full frame is
    // what makes a dead peer visible: its buffered bytes are readable, the read after them
    // fails with ERROR_BROKEN_PIPE and the instance is recycled.
    while (g_bodyGot < g_bodyLen) {
      if (avail == 0) {
        if (g_lastProgress && GetTickCount64() - g_lastProgress > PIPE_PARTIAL_MS) {
          flog_stage("pipe-partial-timeout");
          DropClient();
          return;
        }
        return;
      }
      DWORD chunk = g_bodyLen - g_bodyGot;
      if (chunk > avail) chunk = avail;
      DWORD got = 0;
      if (!ReadFile(g_pipe, g_body + g_bodyGot, chunk, &got, NULL)) {
        DWORD e = GetLastError();
        if (e == ERROR_NO_DATA) {
          if (g_lastProgress && GetTickCount64() - g_lastProgress > PIPE_PARTIAL_MS) {
            flog_stage("pipe-partial-timeout");
            DropClient();
            return;
          }
          return;  // nonblocking pipe has nothing right now
        }
        DropClient();  // ERROR_BROKEN_PIPE / ERROR_PIPE_NOT_CONNECTED: peer is gone
        return;
      }
      if (got == 0) {
        DropClient();
        return;
      }
      g_bodyGot += got;
      g_lastProgress = GetTickCount64();
      avail = avail >= got ? avail - got : 0;
    }
    g_body[g_bodyLen] = 0;
    char* body = g_body;
    u32 bodyLen = g_bodyLen;
    g_body = NULL;
    g_bodyLen = 0;
    g_bodyGot = 0;
    g_lastProgress = 0;
    g_haveHeader = false;
    char* outmem = static_cast<char*>(palloc(OUT_CAP));
    if (!outmem) {
      pfree(body);
      DropClient();
      return;
    }
    OutBuf b;
    out_init(&b, outmem, OUT_CAP);
    bool stop = HandleFrame(body, bodyLen, &b);
    pfree(body);
    bool sent = SendFrame(g_pipe, &b);
    pfree(outmem);
    if (!sent) {
      // The client died mid-frame (the stress test closes the handle right after a half
      // body). Without this the instance stays 'connected' forever and every reconnect
      // gets ERROR_PIPE_BUSY.
      DropClient();
      return;
    }
    if (stop) {
      g_agent.stopFlag = 1;
      g_stopAt = GetTickCount64();
      return;
    }
  }
}

// The timer queue runs callbacks on several pool threads at once: two of them only have to
// overlap once and both see the same half-read frame, so one thread consumes the header while
// the other consumes the body and the client is left waiting. CreateTimerQueueTimer's
// callback is not serialised by default, so it is serialised here.
static volatile LONG g_tickBusy = 0;

static void CALLBACK AgentTick(void* param, BOOLEAN fired) {
  (void)param;
  (void)fired;
  if (InterlockedCompareExchange(&g_tickBusy, 1, 0) != 0) return;
  AgentTickBody();
  InterlockedExchange(&g_tickBusy, 0);
}

static void CreatePipeInstance() {
  flog_stage("pipe-create");
  g_pipe = CreateNamedPipeA(g_pipeName,
                            PIPE_ACCESS_DUPLEX,
                            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                            PIPE_UNLIMITED_INSTANCES,
                            1024 * 1024, 1024 * 1024, 0, NULL);
  if (g_pipe == INVALID_HANDLE_VALUE) {
    log_add("error", "CreateNamedPipe failed");
    flog_stage("pipe-create-failed");
    return;
  }
  g_connected = false;
  g_haveHeader = false;
  FreeBody();
  flog_stage("pipe-ready");
}


// One request and out. Every measurement in notes/ says a long-lived server loses the client:
// a held thread, a timer-queue callback or a pool item all end the process within a few
// minutes. A single call that serves exactly one frame and returns does not, so the client
// talks to the executor by injecting once per request.
bool pipe_serve_once() {
  BuildPipeName();
  // The injector probes the pipe with its own short-lived connection to prove the hijack
  // really ran, so an empty connection is not an error: close it and listen again.
  for (int attempt = 0; attempt < 4; attempt++) {
  HANDLE h = CreateNamedPipeA(g_pipeName, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE, 1,
                              1024 * 1024, 1024 * 1024, 0, NULL);
  if (h == INVALID_HANDLE_VALUE) {
    flog_stage("once-create-failed");
    Sleep(20);
    continue;
  }
  flog_stage("once-ready");
  BOOL connected = ConnectNamedPipe(h, NULL);
  if (!connected && GetLastError() != ERROR_PIPE_CONNECTED) {
    flog_stage("once-noconn");
    CloseHandle(h);
    continue;
  }
  flog_stage("once-connected");
  char hdr[4];
  if (!ReadAll(h, hdr, 4)) {
    flog_stage("once-empty");
    CloseHandle(h);
    continue;
  }
  const u32 len = static_cast<u32>(static_cast<unsigned char>(hdr[0])) |
                  (static_cast<u32>(static_cast<unsigned char>(hdr[1])) << 8) |
                  (static_cast<u32>(static_cast<unsigned char>(hdr[2])) << 16) |
                  (static_cast<u32>(static_cast<unsigned char>(hdr[3])) << 24);
  if (len > 16u * 1024u * 1024u) {
    CloseHandle(h);
    return false;
  }
  char* body = static_cast<char*>(palloc(len + 1));
  if (!body) {
    CloseHandle(h);
    return false;
  }
  if (len && !ReadAll(h, body, len)) {
    pfree(body);
    CloseHandle(h);
    return false;
  }
  body[len] = 0;
  char* outmem = static_cast<char*>(palloc(OUT_CAP));
  if (!outmem) {
    pfree(body);
    CloseHandle(h);
    return false;
  }
  OutBuf b;
  out_init(&b, outmem, OUT_CAP);
  HandleFrame(body, len, &b);
  SendFrame(h, &b);
  pfree(outmem);
  pfree(body);
  CloseHandle(h);
  flog_stage("once-exit");
  return true;
  }
  flog_stage("once-giveup");
  return false;
}
// Installs the tick and returns: the caller (a hijacked game thread) must go back to
// whatever it was doing immediately.
bool pipe_start() {
  flog_stage("pipe-enter");
  BuildPipeName();
  log_add("info", "pipe server starting");
  log_add("info", g_pipeName);
  CreatePipeInstance();
  if (g_pipe == INVALID_HANDLE_VALUE) return false;
  if (!CreateTimerQueueTimer(&g_timer, NULL, AgentTick, NULL, 10, 25, WT_EXECUTEDEFAULT)) {
    log_add("error", "CreateTimerQueueTimer failed");
    flog_stage("pipe-timer-failed");
    return false;
  }
  flog_stage("pipe-timer-armed");
  return true;
}