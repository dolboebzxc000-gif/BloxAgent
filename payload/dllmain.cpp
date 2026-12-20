// BloxAgent payload - DLL entry point.
//
// The whole initialisation runs on a private thread so that nothing heavy
// happens under the loader lock, and so that a manual-mapped image (whose
// DllMain is invoked by the injector stub) behaves exactly like a
// LoadLibrary one.
#include "agent.h"

// x64 SEH lives in .pdata, and the unwinder only sees .pdata of images the loader knows
// about. A manual map bypasses the loader, so the table is registered by hand: otherwise
// the first access violation inside a command handler takes the whole client down.
void seh_init(void* base) {
  if (!base) return;
  u8* img = (u8*)base;
  IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)img;
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
  IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(img + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE) return;
  IMAGE_DATA_DIRECTORY dir =
      nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
  if (!dir.VirtualAddress || !dir.Size) return;
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (!ntdll) return;
  typedef BOOLEAN(WINAPI * AddFn)(PRUNTIME_FUNCTION, DWORD, DWORD_PTR);
  AddFn add = (AddFn)(void*)GetProcAddress(ntdll, "RtlAddFunctionTable");
  if (!add) return;
  DWORD count = dir.Size / sizeof(RUNTIME_FUNCTION);
  if (!count) return;
  add((PRUNTIME_FUNCTION)(img + dir.VirtualAddress), count, (DWORD_PTR)base);
}

// The memory scan behind ex_init walks the whole address space and reads other images'
// pages. For an A/B run it has to be possible to start the agent without it: the marker
// file is created by the tester, the payload only reads it.
static bool SkipExInit() {
  char path[512];
  path[0] = 0;
  DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", path, 400);
  if (!n || n > 400) return false;
  const char* tail = "\\BloxAgent\\noexinit";
  for (int i = 0; tail[i] && n < 500; i++) path[n++] = tail[i];
  path[n] = 0;
  HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) return false;
  CloseHandle(h);
  return true;
}

static DWORD WINAPI AgentMain(void* param) {
  (void)param;
  flog_stage("dllmain-thread-enter");
  log_init();
  log_add("info", "bloxagent " BLOX_VERSION " starting");
  if (SkipExInit()) flog_stage("ex_init skipped (marker)");
  else ex_init();
  flog_stage("ex_init done");
  pipe_start();
  flog_stage("agent-thread-exit");
  return 0;
}

static void StartAgent(HMODULE hinst) {
  if (InterlockedCompareExchange(&g_agent.initialized, 1, 0) != 0) return;
  g_agent.hSelf = hinst;
  g_agent.pid = GetCurrentProcessId();
  g_agent.startTick = GetTickCount64();
  g_agent.heap = GetProcessHeap();
  seh_init((void*)hinst);
  HANDLE th = CreateThread(NULL, 0, AgentMain, NULL, 0, NULL);
  if (th) CloseHandle(th);
}

extern "C" __declspec(dllexport) BOOL WINAPI BloxAgentEntry(HMODULE hinst, DWORD reason, LPVOID reserved) {
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH) {
    DisableThreadLibraryCalls(hinst);
    StartAgent(hinst);
  }
  return TRUE;
}

// Inline entry for protected targets: a hijacked game thread enters here, sets the agent
// up and returns at once. The pipe server lives on a timer-queue pool thread, so the
// hijacked thread is handed back and the client never sees a frozen worker.
// The injector passes the RIP it interrupted as the second argument, so the log shows
// which thread was stolen even if the payload never gets as far as the pipe.
static const char kHex[] = "0123456789abcdef";

static void LogOrigin(const char* tag, u64 origin) {
  // No user32 and no CRT here, so the hex is formatted by hand.
  char line[96];
  int n = 0;
  while (tag[n] && n < 32) { line[n] = tag[n]; n++; }
  const char* sep = " origin=";
  for (int i = 0; sep[i] && n < (int)sizeof(line) - 20; i++) line[n++] = sep[i];
  for (int shift = 60; shift >= 0; shift -= 4) line[n++] = kHex[(origin >> shift) & 0xF];
  line[n] = 0;
  flog_stage(line);
}

extern "C" __declspec(dllexport) DWORD WINAPI BloxAgentRun(HMODULE hinst, u64 origin) {
  // First instruction on purpose: if the hijacked thread dies before the pipe
  // exists, this line is the only evidence that the payload ever ran.
  LogOrigin("run-enter", origin);
  if (InterlockedCompareExchange(&g_agent.initialized, 1, 0) != 0) return 0;
  g_agent.hSelf = hinst;
  g_agent.pid = GetCurrentProcessId();
  g_agent.startTick = GetTickCount64();
  g_agent.heap = GetProcessHeap();
  seh_init((void*)hinst);

  log_init();
  log_add("info", "bloxagent " BLOX_VERSION " starting (inline)");
  if (SkipExInit()) flog_stage("ex_init skipped (marker)");
  else ex_init();
  flog_stage("ex_init done");
  pipe_start();
  flog_stage("run-exit");
  return 0;
}


// One request and out: the hijacked thread serves a single frame and goes back to its work.
// This is the entry the client uses - see notes/ for why a long-lived server is a dead end.
extern "C" __declspec(dllexport) DWORD WINAPI BloxOnce(HMODULE hinst, u64 origin, u64 entryRsp) {
  LogOrigin("once-enter", origin);
  ex_set_entry(origin, entryRsp);
  if (InterlockedCompareExchange(&g_agent.initialized, 1, 0) != 0) return 0;
  g_agent.hSelf = hinst;
  g_agent.pid = GetCurrentProcessId();
  g_agent.startTick = GetTickCount64();
  g_agent.heap = GetProcessHeap();
  seh_init((void*)hinst);
  log_init();
  log_add("info", "bloxagent " BLOX_VERSION " one-shot");
  if (SkipExInit()) flog_stage("ex_init skipped (marker)");
  else ex_init();
  flog_stage("ex_init done");
  pipe_serve_once();
  flog_stage("once-return");
  return 0;
}
// Inline entry that gives the calling thread back: the injector hijacks a live host
// thread, this function moves the agent to a private worker and returns immediately, so
// the stub restores the original context and the host thread keeps doing its job.
// EXPERIMENTAL: on Roblox/Hyperion the CreateThread below is accepted but the new thread
// never runs (the agent logs runthread-enter/runthread-exit and nothing else), so the pipe
// never appears. Kept for targets without a thread-creation filter; not the default.
extern "C" __declspec(dllexport) DWORD WINAPI BloxAgentRunThread(HMODULE hinst, u64 origin) {
  LogOrigin("runthread-enter", origin);
  if (InterlockedCompareExchange(&g_agent.initialized, 1, 0) != 0) return 0;
  g_agent.hSelf = hinst;
  g_agent.pid = GetCurrentProcessId();
  g_agent.startTick = GetTickCount64();
  g_agent.heap = GetProcessHeap();
  seh_init((void*)hinst);
  HANDLE th = CreateThread(NULL, 0, AgentMain, NULL, 0, NULL);
  if (!th) {
    flog_stage("runthread-spawn-fail");
    return 1;
  }
  CloseHandle(th);
  flog_stage("runthread-exit");
  return 0;
}

BOOL WINAPI DllMain(HMODULE hinst, DWORD reason, LPVOID reserved) {
  return BloxAgentEntry(hinst, reason, reserved);
}