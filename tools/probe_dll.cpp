// BloxAgent probe payload: the smallest possible manual-mapped DLL.
//
// It exists to separate two explanations for a client that dies ~2.5 minutes after
// injection: (a) the mapped image itself is noticed / the mapping corrupts something,
// or (b) stealing a live thread (or the agent's runtime work) is what kills the client.
//   ProbeNoop   - logs that it ran and returns, the hijacked thread goes back to work
//   ProbeSleep  - logs and parks the hijacked thread for ten minutes
#include <windows.h>
#include <tlhelp32.h>

static const char kHex[] = "0123456789abcdef";

static void ProbeLog(const char* tag) {
  wchar_t dir[MAX_PATH];
  DWORD n = GetTempPathW(MAX_PATH, dir);
  if (!n || n + 20 >= MAX_PATH) return;
  char line[128];
  int p = 0;
  DWORD pid = GetCurrentProcessId(), tid = GetCurrentThreadId();
  for (int i = 7; i >= 0; i--) line[p++] = kHex[(tid >> (i * 4)) & 0xF];
  line[p++] = ' ';
  for (int i = 0; tag[i] && p < 100; i++) line[p++] = tag[i];
  line[p++] = 13;
  line[p++] = 10;
  DWORD wrote = 0;
  const wchar_t* names[2] = {L"bloxprobe.log", L"bloxprobe2.log"};
  for (int k = 0; k < 2; k++) {
    wchar_t path[MAX_PATH];
    lstrcpynW(path, dir, MAX_PATH);
    lstrcatW(path, names[k]);
    HANDLE h = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
      WriteFile(h, line, (DWORD)p, &wrote, NULL);
      CloseHandle(h);
    }
  }
  (void)pid;
}

extern "C" __declspec(dllexport) DWORD WINAPI ProbeNoop(HMODULE hinst, unsigned long long origin) {
  (void)hinst; (void)origin;
  ProbeLog("noop-enter");
  return 0;
}

extern "C" __declspec(dllexport) DWORD WINAPI ProbeSleep(HMODULE hinst, unsigned long long origin) {
  (void)hinst; (void)origin;
  ProbeLog("sleep-enter");
  Sleep(600000);
  ProbeLog("sleep-exit");
  return 0;
}

static DWORD WINAPI ProbeThreadBody(void* param) {
  (void)param;
  ProbeLog("thread-enter");
  Sleep(600000);
  ProbeLog("thread-exit");
  return 0;
}

// Does the target let a never-seen thread start at all? Two different entry points, because
// the protection may hook kernelbase!CreateThread while leaving ntdll reachable, or the
// other way round. A success here removes thread stealing from the design completely.
extern "C" __declspec(dllexport) DWORD WINAPI ProbeThread(unsigned long long origin) {
  (void)origin;
  typedef LONG(NTAPI * NtCreateThreadExFn)(PHANDLE, ACCESS_MASK, void*, HANDLE, void*, void*,
                                           void*, ULONG, SIZE_T, SIZE_T, void*);
  ProbeLog("ntcreatethreadex-enter");
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  auto fn = reinterpret_cast<NtCreateThreadExFn>(reinterpret_cast<void*>(
      GetProcAddress(ntdll, "NtCreateThreadEx")));
  if (!fn) {
    ProbeLog("ntcreatethreadex-missing");
    return 0;
  }
  HANDLE th = NULL;
  LONG st = fn(&th, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), ProbeThreadBody, NULL, NULL, 0, 0, 0, NULL);
  ProbeLog(st == 0 ? "ntcreatethreadex-ok" : "ntcreatethreadex-fail");
  if (st == 0 && th) CloseHandle(th);
  return 0;
}

extern "C" __declspec(dllexport) DWORD WINAPI ProbeThread2(unsigned long long origin) {
  (void)origin;
  typedef LONG(NTAPI * RtlCreateUserThreadFn)(HANDLE, void*, BOOLEAN, ULONG, SIZE_T, SIZE_T,
                                              void*, void*, PHANDLE, void*);
  ProbeLog("rtlcreateuserthread-enter");
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  auto fn = reinterpret_cast<RtlCreateUserThreadFn>(reinterpret_cast<void*>(
      GetProcAddress(ntdll, "RtlCreateUserThread")));
  if (!fn) {
    ProbeLog("rtlcreateuserthread-missing");
    return 0;
  }
  HANDLE th = NULL;
  LONG st = fn(GetCurrentProcess(), NULL, FALSE, 0, 0, 0, ProbeThreadBody, NULL, &th, NULL);
  ProbeLog(st == 0 ? "rtlcreateuserthread-ok" : "rtlcreateuserthread-fail");
  if (th) CloseHandle(th);
  return 0;
}

// An APC runs on a thread that is already in an alertable wait: no thread is stolen and the
// thread goes straight back to its job. Every completed APC queues its successor on the same
// thread, so a thread that keeps waiting keeps servicing the agent.
static DWORD g_apcCount = 0;

static VOID CALLBACK ProbeApc(ULONG_PTR param) {
  (void)param;
  if (InterlockedIncrement(reinterpret_cast<volatile LONG*>(&g_apcCount)) < 64)
    ProbeLog("apc-enter");
  QueueUserAPC(ProbeApc, GetCurrentThread(), 0);
}

extern "C" __declspec(dllexport) DWORD WINAPI ProbeApcArm(unsigned long long origin) {
  (void)origin;
  ProbeLog("apc-arm");
  DWORD pid = GetCurrentProcessId();
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  if (snap == INVALID_HANDLE_VALUE) return 0;
  THREADENTRY32 te;
  te.dwSize = sizeof(te);
  int queued = 0;
  if (Thread32First(snap, &te)) {
    do {
      if (te.th32OwnerProcessID != pid) continue;
      HANDLE th = OpenThread(THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
      if (!th) continue;
      if (QueueUserAPC(ProbeApc, th, 0)) queued++;
      CloseHandle(th);
    } while (Thread32Next(snap, &te));
  }
  CloseHandle(snap);
  char line[64];
  int p = 0;
  const char* pre = "apc-queued=";
  for (int i = 0; pre[i]; i++) line[p++] = pre[i];
  if (queued >= 100) line[p++] = static_cast<char>('0' + queued / 100);
  if (queued >= 10) line[p++] = static_cast<char>('0' + (queued / 10) % 10);
  line[p++] = static_cast<char>('0' + queued % 10);
  line[p] = 0;
  ProbeLog(line);
  return 0;
}

// IAT hook of Sleep/SleepEx inside the game image: the game keeps running its own threads,
// we only get a call every time it goes to sleep. No thread is stolen, nothing is frozen.
static void(__stdcall* g_origSleep)(DWORD) = nullptr;
static DWORD(WINAPI* g_origSleepEx)(DWORD, BOOL) = nullptr;
static volatile LONG g_sleepCalls = 0;

static void __stdcall ProbeSleepDetour(DWORD ms) {
  if (InterlockedIncrement(&g_sleepCalls) <= 3) ProbeLog("sleep-call");
  g_origSleep(ms);
}

static DWORD WINAPI ProbeSleepExDetour(DWORD ms, BOOL alertable) {
  if (InterlockedIncrement(&g_sleepCalls) <= 3) ProbeLog("sleepex-call");
  return g_origSleepEx(ms, alertable);
}

static bool NameIs(const char* a, const char* b) {
  int i = 0;
  for (; a[i] && b[i]; i++)
    if (a[i] != b[i]) return false;
  return a[i] == b[i];
}

extern "C" __declspec(dllexport) DWORD WINAPI ProbeIatHook(HMODULE hinst, unsigned long long origin) {
  (void)origin;
  ProbeLog("iat-hook-enter");
  if (!g_origSleep) g_origSleep = reinterpret_cast<void(__stdcall*)(DWORD)>(
      reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Sleep")));
  if (!g_origSleepEx) g_origSleepEx = reinterpret_cast<DWORD(WINAPI*)(DWORD, BOOL)>(
      reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SleepEx")));
  (void)hinst;  // the first stub argument is the probe itself, not the game image
  HMODULE game = GetModuleHandleW(NULL);
  const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(game);
  const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
      reinterpret_cast<const unsigned char*>(game) + dos->e_lfanew);
  const IMAGE_DATA_DIRECTORY& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (!dir.VirtualAddress) {
    ProbeLog("iat-no-dir");
    return 0;
  }
  auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
      reinterpret_cast<unsigned char*>(game) + dir.VirtualAddress);
  int patched = 0;
  for (; desc->Name; desc++) {
    auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(
        reinterpret_cast<unsigned char*>(game) + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk
                                                                          : desc->FirstThunk));
    auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(
        reinterpret_cast<unsigned char*>(game) + desc->FirstThunk);
    for (; thunk->u1.AddressOfData; thunk++, iat++) {
      if (thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) continue;
      const auto* name = reinterpret_cast<const char*>(
          reinterpret_cast<const unsigned char*>(game) + thunk->u1.AddressOfData + 2);
      void* replacement = nullptr;
      if (NameIs(name, "Sleep")) replacement = reinterpret_cast<void*>(&ProbeSleepDetour);
      else if (NameIs(name, "SleepEx")) replacement = reinterpret_cast<void*>(&ProbeSleepExDetour);
      if (!replacement) continue;
      DWORD old = 0;
      if (VirtualProtect(iat, sizeof(void*), PAGE_READWRITE, &old)) {
        *reinterpret_cast<void**>(iat) = replacement;
        VirtualProtect(iat, sizeof(void*), old, &old);
        patched++;
      }
    }
  }
  char line[64];
  int p = 0;
  const char* pre = "iat-patched=";
  for (int i = 0; pre[i]; i++) line[p++] = pre[i];
  line[p++] = static_cast<char>('0' + patched % 10);
  line[p] = 0;
  ProbeLog(line);
  return 0;
}

// A timer-queue callback runs on a system thread-pool thread inside this process. Neither the
// game's threads nor our hijacked thread are involved: the pool thread exists for us and no
// game thread is ever frozen.
static volatile LONG g_ticks = 0;
static VOID CALLBACK ProbeTimerCb(void* param, BOOLEAN fired) {
  (void)param; (void)fired;
  LONG n = InterlockedIncrement(&g_ticks);
  if (n <= 3) ProbeLog("timer-tick");
  else if (n == 20) ProbeLog("timer-20");
  else if (n == 200) ProbeLog("timer-200");
}

extern "C" __declspec(dllexport) DWORD WINAPI ProbeTimer(unsigned long long origin) {
  (void)origin;
  ProbeLog("timer-arm");
  HANDLE timer = NULL;
  BOOL ok = CreateTimerQueueTimer(&timer, NULL, ProbeTimerCb, NULL, 10, 50, WT_EXECUTEDEFAULT);
  ProbeLog(ok ? "timer-ok" : "timer-fail");
  return 0;
}

// Same callback, one tick every ten seconds: separates "our code runs at all" from
// "our code runs often enough to be caught by a periodic scan".
extern "C" __declspec(dllexport) DWORD WINAPI ProbeTimerSlow(unsigned long long origin) {
  (void)origin;
  ProbeLog("tslow-arm");
  HANDLE timer = NULL;
  BOOL ok = CreateTimerQueueTimer(&timer, NULL, ProbeTimerCb, NULL, 5000, 10000, WT_EXECUTEDEFAULT);
  ProbeLog(ok ? "tslow-ok" : "tslow-fail");
  return 0;
}

// Same timer path plus a real non-blocking named pipe, to see which half is fatal.
static HANDLE g_probePipe = INVALID_HANDLE_VALUE;
static volatile LONG g_pipeTicks = 0;
static VOID CALLBACK ProbePipeTick(void* param, BOOLEAN fired) {
  (void)param; (void)fired;
  LONG n = InterlockedIncrement(&g_pipeTicks);
  if (g_probePipe == INVALID_HANDLE_VALUE) {
    char name[96];
    int p = 0;
    const char* pre = "\\\\.\\pipe\\BloxProbeTimer.";
    for (int i = 0; pre[i] && p < 80; i++) name[p++] = pre[i];
    DWORD pid = GetCurrentProcessId();
    char num[12];
    int q = 0;
    if (!pid) num[q++] = '0';
    while (pid) { num[q++] = static_cast<char>('0' + pid % 10); pid /= 10; }
    while (q) name[p++] = num[--q];
    name[p] = 0;
    g_probePipe = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT,
                                   1, 65536, 65536, 0, NULL);
    ProbeLog(g_probePipe == INVALID_HANDLE_VALUE ? "ppipe-create-fail" : "ppipe-create-ok");
    return;
  }
  if (n <= 2) {
    BOOL c = ConnectNamedPipe(g_probePipe, NULL);
    ProbeLog(c ? "ppipe-connect-ok" : "ppipe-connect-listen");
  }
}

extern "C" __declspec(dllexport) DWORD WINAPI ProbeTimerPipe(unsigned long long origin) {
  (void)origin;
  ProbeLog("ptimer-arm");
  HANDLE timer = NULL;
  BOOL ok = CreateTimerQueueTimer(&timer, NULL, ProbePipeTick, NULL, 10, 25, WT_EXECUTEDEFAULT);
  ProbeLog(ok ? "ptimer-ok" : "ptimer-fail");
  return 0;
}

// Inline hook of kernelbase!SleepEx (Sleep forwards to it with a tail jmp), the one place
// every sleeping thread in the game passes through. The detour runs for microseconds and
// the thread keeps its normal progress: unlike a timer-queue callback, nothing new is
// registered in the process and no game thread is taken away.
static void* g_trampoline = nullptr;
static DWORD(WINAPI* g_realSleepEx)(DWORD, BOOL) = nullptr;
static volatile LONG g_hookCalls = 0;

static DWORD WINAPI ProbeSleepExHook(DWORD ms, BOOL alertable) {
  LONG n = InterlockedIncrement(&g_hookCalls);
  if (n <= 3) ProbeLog("sleephook-call");
  return g_realSleepEx(ms, alertable);
}

extern "C" __declspec(dllexport) DWORD WINAPI ProbeHookSleepEx(unsigned long long origin) {
  (void)origin;
  ProbeLog("hook-enter");
  HMODULE kb = GetModuleHandleW(L"KernelBase.dll");
  if (!kb) {
    ProbeLog("hook-no-kernelbase");
    return 0;
  }
  unsigned char* target = reinterpret_cast<unsigned char*>(
      reinterpret_cast<void*>(GetProcAddress(kb, "SleepEx")));
  if (!target) {
    ProbeLog("hook-no-sleepex");
    return 0;
  }
  // Expected prologue: mov r11,rsp ; mov [r11+8],rbx  (3 + 5 bytes). Anything else and the
  // hook is refused: a wrong split would corrupt the function instead of redirecting it.
  const unsigned char expected[8] = {0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x5B, 0x08, 0x00};
  for (int i = 0; i < 7; i++) {
    if (target[i] != expected[i]) {
      ProbeLog("hook-prologue-mismatch");
      return 0;
    }
  }
  // A direct RWX allocation is refused inside the protected process, so take RW first and
  // only then flip the page to RX.
  // Both a fresh RWX allocation and flipping a fresh page to executable are refused inside
  // the protected process. The agent's own image, however, is already executable: flip one
  // of its data pages instead and put the trampoline there.
  __declspec(align(16)) static unsigned char trampStore[512];
  void* mem = trampStore;
  DWORD memOld = 0;
  if (!VirtualProtect(mem, sizeof(trampStore), PAGE_EXECUTE_READWRITE, &memOld)) {
    ProbeLog("hook-self-exec-fail");
    return 0;
  }
  unsigned char* tramp = static_cast<unsigned char*>(mem);
  for (int i = 0; i < 8; i++) tramp[i] = target[i];
  tramp[8] = 0xE9;
  *reinterpret_cast<int*>(tramp + 9) =
      static_cast<int>((target + 8) - (tramp + 13));
  FlushInstructionCache(GetCurrentProcess(), tramp, 16);
  g_trampoline = tramp;
  g_realSleepEx = reinterpret_cast<DWORD(WINAPI*)(DWORD, BOOL)>(reinterpret_cast<void*>(tramp));
  DWORD old = 0;
  if (!VirtualProtect(target, 8, PAGE_EXECUTE_READWRITE, &old)) {
    ProbeLog("hook-protect-fail");
    return 0;
  }
  DWORD rel = static_cast<DWORD>(reinterpret_cast<unsigned char*>(&ProbeSleepExHook) - (target + 5));
  target[0] = 0xE9;
  *reinterpret_cast<DWORD*>(target + 1) = rel;
  target[5] = 0x90;
  target[6] = 0x90;
  target[7] = 0x90;
  VirtualProtect(target, 8, old, &old);
  FlushInstructionCache(GetCurrentProcess(), target, 8);
  ProbeLog("hook-ok");
  return 0;
}

// A thread-pool work item (no timer object involved). It holds the pool thread for a while
// and logs, which tells "foreign code on a pool thread" apart from "a timer was registered".
static DWORD WINAPI ProbeWorkItem(void* param) {
  (void)param;
  ProbeLog("work-enter");
  for (int i = 0; i < 300; i++) {
    if (i == 10) ProbeLog("work-10");
    Sleep(100);
  }
  ProbeLog("work-exit");
  return 0;
}

extern "C" __declspec(dllexport) DWORD WINAPI ProbeWork(unsigned long long origin) {
  (void)origin;
  ProbeLog("work-arm");
  BOOL ok = QueueUserWorkItem(ProbeWorkItem, nullptr, WT_EXECUTEDEFAULT);
  ProbeLog(ok ? "work-ok" : "work-fail");
  return 0;
}

// One request and out: the hijacked thread serves a single frame on a named pipe and then
// returns to whatever it was doing. This is the only shape that survived every measurement
// so far - the client keeps living because no thread is held and no pool callback is kept.
extern "C" __declspec(dllexport) DWORD WINAPI ProbeOnce(unsigned long long origin) {
  (void)origin;
  ProbeLog("once-enter");
  char name[96];
  int p = 0;
  const char* pre = "\\\\.\\pipe\\BloxOnce.";
  for (int i = 0; pre[i] && p < 80; i++) name[p++] = pre[i];
  DWORD pid = GetCurrentProcessId();
  char num[12];
  int q = 0;
  if (!pid) num[q++] = '0';
  while (pid) { num[q++] = static_cast<char>('0' + pid % 10); pid /= 10; }
  while (q) name[p++] = num[--q];
  name[p] = 0;
  HANDLE h = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE,
                              1, 65536, 65536, 0, NULL);
  if (h == INVALID_HANDLE_VALUE) {
    ProbeLog("once-create-fail");
    return 0;
  }
  ProbeLog("once-ready");
  DWORD t0 = GetTickCount();
  BOOL connected = ConnectNamedPipe(h, NULL);
  if (!connected && GetLastError() != ERROR_PIPE_CONNECTED) {
    ProbeLog("once-noconn");
    CloseHandle(h);
    return 0;
  }
  ProbeLog("once-connected");
  char hdr[4];
  DWORD got = 0;
  if (ReadFile(h, hdr, 4, &got, NULL) && got == 4) {
    DWORD len = static_cast<unsigned char>(hdr[0]) | (static_cast<unsigned char>(hdr[1]) << 8) |
                (static_cast<unsigned char>(hdr[2]) << 16) | (static_cast<unsigned char>(hdr[3]) << 24);
    if (len && len < 512) {
      static char body[512];
      if (ReadFile(h, body, len, &got, NULL) && got == len) {
        ProbeLog("once-got-frame");
        char out[128];
        int n = 0;
        const char* msg = "{\"ok\":true,\"echo_ms\":";
        for (int i = 0; msg[i]; i++) out[n++] = msg[i];
        DWORD dt = GetTickCount() - t0;
        char d[12];
        int k = 0;
        if (!dt) d[k++] = '0';
        while (dt) { d[k++] = static_cast<char>('0' + dt % 10); dt /= 10; }
        while (k) out[n++] = d[--k];
        out[n++] = '}';
        DWORD wlen = static_cast<DWORD>(n);
        WriteFile(h, &wlen, 4, &got, NULL);
        WriteFile(h, out, wlen, &got, NULL);
        ProbeLog("once-replied");
      }
    }
  }
  CloseHandle(h);
  ProbeLog("once-exit");
  return 0;
}

BOOL WINAPI DllMain(HMODULE hinst, DWORD reason, LPVOID reserved) {
  (void)hinst;
  if (reason == DLL_PROCESS_ATTACH) ProbeLog("dllmain-attach");
  (void)reserved;
  return TRUE;
}