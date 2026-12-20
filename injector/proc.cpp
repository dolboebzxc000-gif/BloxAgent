#include "proc.h"

#include <tlhelp32.h>

#include "jsonw.h"

std::string ProcessImageName(DWORD pid) {
  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!h) return std::string();
  wchar_t buf[1024];
  DWORD n = 1024;
  std::string out;
  if (QueryFullProcessImageNameW(h, 0, buf, &n)) out = ImageNameFromPath(Narrow(std::wstring(buf, n)));
  CloseHandle(h);
  return out;
}

std::string ToLowerAscii(const std::string& s) {
  std::string out = s;
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
  }
  return out;
}

std::string ImageNameFromPath(const std::string& path) {
  size_t p = path.find_last_of("\\/");
  if (p == std::string::npos) return path;
  return path.substr(p + 1);
}

static std::string QueryImagePath(DWORD pid) {
  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!h) return std::string();
  wchar_t buf[1024];
  DWORD n = (DWORD)(sizeof(buf) / sizeof(buf[0]));
  std::string out;
  if (QueryFullProcessImageNameW(h, 0, buf, &n)) {
    out = Narrow(std::wstring(buf, n));
  }
  CloseHandle(h);
  return out;
}

struct WindowSearch {
  DWORD pid = 0;
  bool found = false;
};

static BOOL CALLBACK WindowProc(HWND hwnd, LPARAM lp) {
  WindowSearch* ws = reinterpret_cast<WindowSearch*>(lp);
  DWORD owner = 0;
  GetWindowThreadProcessId(hwnd, &owner);
  if (owner != ws->pid) return TRUE;
  if (!IsWindowVisible(hwnd)) return TRUE;
  if (GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;
  ws->found = true;
  return FALSE;
}

bool ProcessHasWindow(DWORD pid) {
  WindowSearch ws;
  ws.pid = pid;
  EnumWindows(WindowProc, reinterpret_cast<LPARAM>(&ws));
  return ws.found;
}

bool ProcessAlive(DWORD pid) {
  if (!pid) return false;
  HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!h) return false;
  bool alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
  CloseHandle(h);
  return alive;
}

std::vector<ProcEntry> ListProcesses() {
  std::vector<ProcEntry> out;
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) return out;
  PROCESSENTRY32W pe;
  pe.dwSize = sizeof(pe);
  if (Process32FirstW(snap, &pe)) {
    do {
      ProcEntry e;
      e.pid = pe.th32ProcessID;
      e.name = Narrow(pe.szExeFile);
      if (e.pid == 0) continue;
      e.path = QueryImagePath(e.pid);
      out.push_back(e);
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
  return out;
}

FoundProcess FindProcessByName(const std::string& name) {
  FoundProcess res;
  if (name.empty()) return res;
  std::string want = ToLowerAscii(name);
  std::string want_exe = want;
  if (want_exe.size() < 4 || want_exe.compare(want_exe.size() - 4, 4, ".exe") != 0) want_exe += ".exe";
  std::vector<ProcEntry> procs = ListProcesses();
  for (const ProcEntry& p : procs) {
    std::string lower = ToLowerAscii(p.name);
    if (lower != want && lower != want_exe) continue;
    bool has_window = ProcessHasWindow(p.pid);
    res.pids.push_back(p.pid);
    if (res.path.empty()) res.path = p.path;
    if (res.name.empty()) res.name = p.name;
    if (has_window && res.main_pid == 0) res.main_pid = p.pid;
  }
  if (res.pids.empty()) return res;
  res.found = true;
  if (res.main_pid == 0) res.main_pid = res.pids.front();
  return res;
}

TargetModule FindModuleInProcess(DWORD pid, const std::string& dllName) {
  TargetModule tm;
  std::string want = ToLowerAscii(ImageNameFromPath(dllName));
  HANDLE snap = INVALID_HANDLE_VALUE;
  for (int i = 0; i < 5; i++) {
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap != INVALID_HANDLE_VALUE) break;
    if (GetLastError() != ERROR_BAD_LENGTH) break;
    Sleep(10);
  }
  if (snap == INVALID_HANDLE_VALUE) return tm;
  MODULEENTRY32W me;
  me.dwSize = sizeof(me);
  if (Module32FirstW(snap, &me)) {
    do {
      std::string name = Narrow(me.szModule);
      std::string lower = ToLowerAscii(name);
      std::string base = ToLowerAscii(ImageNameFromPath(Narrow(me.szExePath)));
      if (lower != want && base != want) continue;
      tm.found = true;
      tm.base = reinterpret_cast<uint64_t>(me.modBaseAddr);
      tm.size = (uint64_t)me.modBaseSize;
      tm.name = name;
      tm.path = Narrow(me.szExePath);
      break;
    } while (Module32NextW(snap, &me));
  }
  CloseHandle(snap);
  return tm;
}