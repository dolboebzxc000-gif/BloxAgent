#include "inject.h"

#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

#pragma comment(lib, "psapi.lib")

#include "jsonw.h"
#include "manualmap.h"
#include "proc.h"

namespace {

InjectResult Fail(const char* stage, const std::string& text) {
  InjectResult r;
  r.ok = false;
  r.stage = stage;
  r.error = text;
  return r;
}

std::string LastErrorText() { return std::to_string(GetLastError()); }

bool WaitForModule(DWORD pid, const std::string& dllName, DWORD timeoutMs, uint64_t& base);

bool ReadWholeFile(const std::wstring& path, std::vector<uint8_t>& out, std::string& err) {
  HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                         OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    err = "cannot open DLL, GetLastError=" + LastErrorText();
    return false;
  }
  LARGE_INTEGER sz;
  sz.QuadPart = 0;
  if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (64ll * 1024 * 1024)) {
    CloseHandle(h);
    err = "bad DLL size";
    return false;
  }
  out.resize(static_cast<size_t>(sz.QuadPart));
  DWORD got = 0;
  BOOL ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &got, nullptr);
  CloseHandle(h);
  if (!ok || got != out.size()) {
    err = "ReadFile failed on the DLL";
    return false;
  }
  return true;
}

// mov rax, fn / sub rsp,0x28 / call rax / add rsp,0x28 / ret
std::vector<uint8_t> BuildNoArgStub(uint64_t fn) {
  std::vector<uint8_t> s;
  auto b = [&s](uint8_t v) { s.push_back(v); };
  b(0x48); b(0xB8);
  for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(fn >> (8 * i)));
  b(0x48); b(0x83); b(0xEC); b(0x28);
  b(0xFF); b(0xD0);
  b(0x48); b(0x83); b(0xC4); b(0x28);
  b(0xC3);
  return s;
}

// Hijack stub. The interrupted thread is resumed exactly as it was: every
// volatile register is saved and restored, and the original RIP/RSP pair is
// re-installed with mov rsp,imm64 + jmp [rip], never with ret, because ret
// would also have to restore the shadow stack on CET-capable targets.
//
//   sub  rsp, 0x60          ; 0x20 shadow space + 0x40 save area
//   mov  [rsp+0x20], rax    ; ... rcx rdx r8 r9 r10 r11
//   mov  rcx, arg
//   mov  rax, fn
//   call rax
//   mov  rax, [rsp+0x20]    ; ... restore all seven
//   add  rsp, 0x60
//   mov  rsp, orig_rsp
//   jmp  qword ptr [rip+0]
//   dq   orig_rip
std::vector<uint8_t> BuildHijackStub(uint64_t fn, uint64_t arg, uint64_t origRip, uint64_t origRsp) {
  std::vector<uint8_t> s;
  auto b = [&s](uint8_t v) { s.push_back(v); };
  auto imm64 = [&b](uint8_t rex, uint8_t op, uint64_t v) {
    b(rex);
    b(op);
    for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(v >> (8 * i)));
  };
  auto store = [&b](uint8_t rex, uint8_t modrm, uint8_t disp) {
    b(rex);
    b(0x89);
    b(modrm);
    b(0x24);
    b(disp);
  };
  auto load = [&b](uint8_t rex, uint8_t modrm, uint8_t disp) {
    b(rex);
    b(0x8B);
    b(modrm);
    b(0x24);
    b(disp);
  };
  b(0x48); b(0x83); b(0xEC); b(0x60);
  store(0x48, 0x44, 0x20);  // rax
  store(0x48, 0x4C, 0x28);  // rcx
  store(0x48, 0x54, 0x30);  // rdx
  store(0x4C, 0x44, 0x38);  // r8
  store(0x4C, 0x4C, 0x40);  // r9
  store(0x4C, 0x54, 0x48);  // r10
  store(0x4C, 0x5C, 0x50);  // r11
  imm64(0x48, 0xB9, arg);
  imm64(0x48, 0xB8, fn);
  b(0xFF); b(0xD0);
  load(0x48, 0x44, 0x20);
  load(0x48, 0x4C, 0x28);
  load(0x48, 0x54, 0x30);
  load(0x4C, 0x44, 0x38);
  load(0x4C, 0x4C, 0x40);
  load(0x4C, 0x54, 0x48);
  load(0x4C, 0x5C, 0x50);
  b(0x48); b(0x83); b(0xC4); b(0x60);
  imm64(0x48, 0xBC, origRsp);
  b(0xFF); b(0x25); b(0x00); b(0x00); b(0x00); b(0x00);
  for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(origRip >> (8 * i)));
  return s;
}

// Entry stub for map+hijack: calls BloxAgentEntry(base, DLL_PROCESS_ATTACH, 0) on
// the hijacked thread, then restores every volatile register and the original
// RIP/RSP pair, exactly like BuildHijackStub. No loader is involved, so a
// target that blocks LoadLibrary cannot stop the call.
std::vector<uint8_t> BuildEntryStub(uint64_t entry, uint64_t base, uint64_t origRip, uint64_t origRsp) {
  std::vector<uint8_t> s;
  auto b = [&s](uint8_t v) { s.push_back(v); };
  auto imm64 = [&b](uint8_t rex, uint8_t op, uint64_t v) {
    b(rex);
    b(op);
    for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(v >> (8 * i)));
  };
  auto store = [&b](uint8_t rex, uint8_t modrm, uint8_t disp) {
    b(rex); b(0x89); b(modrm); b(0x24); b(disp);
  };
  auto load = [&b](uint8_t rex, uint8_t modrm, uint8_t disp) {
    b(rex); b(0x8B); b(modrm); b(0x24); b(disp);
  };
  b(0x48); b(0x83); b(0xEC); b(0x60);
  store(0x48, 0x44, 0x20);  // rax
  store(0x48, 0x4C, 0x28);  // rcx
  store(0x48, 0x54, 0x30);  // rdx
  store(0x4C, 0x44, 0x38);  // r8
  store(0x4C, 0x4C, 0x40);  // r9
  store(0x4C, 0x54, 0x48);  // r10
  store(0x4C, 0x5C, 0x50);  // r11
  imm64(0x48, 0xB9, base);         // mov rcx, base (hinst)
  b(0xBA); b(0x01); b(0x00); b(0x00); b(0x00);  // mov edx, DLL_PROCESS_ATTACH
  b(0x45); b(0x31); b(0xC0);       // xor r8d, r8d
  imm64(0x48, 0xB8, entry);        // mov rax, entry
  b(0xFF); b(0xD0);                // call rax
  load(0x48, 0x44, 0x20);
  load(0x48, 0x4C, 0x28);
  load(0x48, 0x54, 0x30);
  load(0x4C, 0x44, 0x38);
  load(0x4C, 0x4C, 0x40);
  load(0x4C, 0x54, 0x48);
  load(0x4C, 0x5C, 0x50);
  b(0x48); b(0x83); b(0xC4); b(0x60);
  imm64(0x48, 0xBC, origRsp);
  b(0xFF); b(0x25); b(0x00); b(0x00); b(0x00); b(0x00);
  for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(origRip >> (8 * i)));
  return s;
}


// Two-argument variant of the hijack stub, used by the diag-hijack method:
// calls fn(arg, arg2) on the stolen thread and restores its registers.
std::vector<uint8_t> BuildTwoArgStub(uint64_t fn, uint64_t arg, uint64_t arg2, uint64_t origRip,
                                     uint64_t origRsp) {
  std::vector<uint8_t> s;
  auto b = [&s](uint8_t v) { s.push_back(v); };
  auto imm64 = [&b](uint8_t rex, uint8_t op, uint64_t v) {
    b(rex);
    b(op);
    for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(v >> (8 * i)));
  };
  auto store = [&b](uint8_t rex, uint8_t modrm, uint8_t disp) {
    b(rex); b(0x89); b(modrm); b(0x24); b(disp);
  };
  auto load = [&b](uint8_t rex, uint8_t modrm, uint8_t disp) {
    b(rex); b(0x8B); b(modrm); b(0x24); b(disp);
  };
  b(0x48); b(0x83); b(0xEC); b(0x60);
  store(0x48, 0x44, 0x20);
  store(0x48, 0x4C, 0x28);
  store(0x48, 0x54, 0x30);
  store(0x4C, 0x44, 0x38);
  store(0x4C, 0x4C, 0x40);
  store(0x4C, 0x54, 0x48);
  store(0x4C, 0x5C, 0x50);
  imm64(0x48, 0xB9, arg);
  imm64(0x48, 0xBA, arg2);
  imm64(0x49, 0xB8, origRsp);
  imm64(0x48, 0xB8, fn);
  b(0xFF); b(0xD0);
  load(0x48, 0x44, 0x20);
  load(0x48, 0x4C, 0x28);
  load(0x48, 0x54, 0x30);
  load(0x4C, 0x44, 0x38);
  load(0x4C, 0x4C, 0x40);
  load(0x4C, 0x54, 0x48);
  load(0x4C, 0x5C, 0x50);
  b(0x48); b(0x83); b(0xC4); b(0x60);
  imm64(0x48, 0xBC, origRsp);
  b(0xFF); b(0x25); b(0x00); b(0x00); b(0x00); b(0x00);
  for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(origRip >> (8 * i)));
  return s;
}


uint32_t RvaToOffset(const std::vector<uint8_t>& file, uint32_t rva) {
  if (file.size() < 0x40) return 0;
  uint32_t pe = 0;
  std::memcpy(&pe, file.data() + 0x3C, 4);
  if (pe + 24 + 0x70 > file.size()) return 0;
  uint16_t nsec = 0;
  uint16_t optsz = 0;
  std::memcpy(&nsec, file.data() + pe + 6, 2);
  std::memcpy(&optsz, file.data() + pe + 20, 2);
  size_t off = static_cast<size_t>(pe) + 24 + optsz;
  for (uint16_t i = 0; i < nsec; i++, off += 40) {
    if (off + 40 > file.size()) return 0;
    uint32_t vsize = 0, vaddr = 0, rawsize = 0, rawptr = 0;
    std::memcpy(&vsize, file.data() + off + 8, 4);
    std::memcpy(&vaddr, file.data() + off + 12, 4);
    std::memcpy(&rawsize, file.data() + off + 16, 4);
    std::memcpy(&rawptr, file.data() + off + 20, 4);
    uint32_t span = vsize ? vsize : rawsize;
    if (rva >= vaddr && rva < vaddr + span) return rawptr + (rva - vaddr);
  }
  return 0;
}

// RVA of a named export, or 0 if the DLL does not export it.
uint32_t FindExportRva(const std::vector<uint8_t>& file, const char* wanted) {
  if (file.size() < 0x40) return 0;
  uint32_t pe = 0;
  std::memcpy(&pe, file.data() + 0x3C, 4);
  if (pe + 24 + 0x78 > file.size()) return 0;
  uint32_t expRva = 0;
  std::memcpy(&expRva, file.data() + pe + 24 + 112, 4);
  if (!expRva) return 0;
  uint32_t dir = RvaToOffset(file, expRva);
  if (!dir || dir + 40 > file.size()) return 0;
  uint32_t nfunc = 0, nname = 0, funcs = 0, names = 0, ords = 0;
  std::memcpy(&nfunc, file.data() + dir + 20, 4);
  std::memcpy(&nname, file.data() + dir + 24, 4);
  std::memcpy(&funcs, file.data() + dir + 28, 4);
  std::memcpy(&names, file.data() + dir + 32, 4);
  std::memcpy(&ords, file.data() + dir + 36, 4);
  uint32_t nameOff = RvaToOffset(file, names);
  uint32_t ordOff = RvaToOffset(file, ords);
  uint32_t fnOff = RvaToOffset(file, funcs);
  if (!nameOff || !ordOff || !fnOff) return 0;
  for (uint32_t i = 0; i < nname; i++) {
    uint32_t nrva = 0;
    std::memcpy(&nrva, file.data() + nameOff + i * 4, 4);
    uint32_t noff = RvaToOffset(file, nrva);
    if (!noff || noff >= file.size()) continue;
    if (std::strcmp(reinterpret_cast<const char*>(file.data() + noff), wanted) != 0) continue;
    uint16_t ord = 0;
    std::memcpy(&ord, file.data() + ordOff + i * 2, 2);
    if (ord >= nfunc) return 0;
    uint32_t frva = 0;
    std::memcpy(&frva, file.data() + fnOff + ord * 4, 4);
    return frva;
  }
  return 0;
}

uint32_t PeEntryRva(const std::vector<uint8_t>& file) {
  if (file.size() < 0x40) return 0;
  uint32_t pe = 0;
  std::memcpy(&pe, file.data() + 0x3C, 4);
  if (pe + 0x2C > file.size()) return 0;
  if (std::memcmp(file.data() + pe, "PE\0\0", 4) != 0) return 0;
  uint16_t magic = 0;
  std::memcpy(&magic, file.data() + pe + 24, 2);
  if (magic != 0x20B) return 0;
  uint32_t entry = 0;
  std::memcpy(&entry, file.data() + pe + 24 + 16, 4);
  return entry;
}
struct ModuleRange {
  uint64_t base = 0;
  uint64_t end = 0;
  std::wstring name;
};

// Module ranges of the target, used only to tell "a thread that waits inside a system DLL"
// from "a thread that is busy inside the game's own code".
std::vector<ModuleRange> ListModuleRanges(HANDLE hProc) {
  std::vector<ModuleRange> out;
  std::vector<HMODULE> mods(256);
  DWORD needed = 0;
  for (int round = 0; round < 4; round++) {
    if (!EnumProcessModulesEx(hProc, mods.data(), static_cast<DWORD>(mods.size() * sizeof(HMODULE)),
                              &needed, LIST_MODULES_ALL))
      return out;
    if (needed <= mods.size() * sizeof(HMODULE)) break;
    mods.resize(needed / sizeof(HMODULE) + 16);
  }
  const size_t count = needed / sizeof(HMODULE);
  for (size_t i = 0; i < count && i < mods.size(); i++) {
    MODULEINFO mi;
    std::memset(&mi, 0, sizeof(mi));
    if (!GetModuleInformation(hProc, mods[i], &mi, sizeof(mi))) continue;
    wchar_t name[MAX_PATH] = {0};
    if (!GetModuleBaseNameW(hProc, mods[i], name, MAX_PATH)) continue;
    ModuleRange r;
    r.base = reinterpret_cast<uint64_t>(mi.lpBaseOfDll);
    r.end = r.base + mi.SizeOfImage;
    r.name = name;
    out.push_back(r);
  }
  return out;
}

// Lower is better. -1 means "do not touch": a thread inside ntdll has its user context
// rewritten by the kernel on the way out of the syscall, so the hijack would vanish.
int HijackScore(uint64_t rip, const std::vector<ModuleRange>& mods) {
  for (const ModuleRange& m : mods) {
    if (rip < m.base || rip >= m.end) continue;
    std::wstring n = m.name;
    for (wchar_t& c : n) c = static_cast<wchar_t>(towlower(c));
    if (n == L"ntdll.dll") return -1;
    if (n == L"win32u.dll") return -1;  // a syscall shim: the kernel rebuilds the context
    if (n == L"kernel32.dll" || n == L"kernelbase.dll" || n == L"user32.dll" ||
        n == L"ucrtbase.dll" || n == L"combase.dll" || n == L"ole32.dll" || n == L"msvcrt.dll")
      return 0;
    if (n == L"robloxplayerbeta.exe" || n == L"robloxplayerbeta.dll") return 3;
    return 1;
  }
  return 2;  // not mapped to any module: JIT or a manually mapped region
}

std::string ModuleNameOf(uint64_t rip, const std::vector<ModuleRange>& mods) {
  for (const ModuleRange& m : mods) {
    if (rip < m.base || rip >= m.end) continue;
    std::string out;
    for (wchar_t w : m.name) out.push_back(w < 128 ? static_cast<char>(w) : '?');
    return out + "+0x" + [&] {
      char buf[32];
      snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(rip - m.base));
      return std::string(buf);
    }();
  }
  return "unmapped";
}

std::vector<DWORD> ListThreads(DWORD pid) {
  std::vector<DWORD> out;
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  if (snap == INVALID_HANDLE_VALUE) return out;
  THREADENTRY32 te;
  te.dwSize = sizeof(te);
  if (Thread32First(snap, &te)) {
    do {
      if (te.th32OwnerProcessID == pid) out.push_back(te.th32ThreadID);
    } while (Thread32Next(snap, &te));
  }
  CloseHandle(snap);
  return out;
}

bool WriteRemote(HANDLE hProc, uint64_t addr, const void* buf, size_t n) {
  SIZE_T done = 0;
  if (!WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(addr)), buf, n, &done)) return false;
  return done == n;
}

void* WriteStub(HANDLE hProc, const std::vector<uint8_t>& stub) {
  // Write as RW, then drop to RX: an RWX page in a game process is the loudest
  // possible marker for any integrity scanner.
  void* mem = VirtualAllocEx(hProc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (!mem) return nullptr;
  if (!WriteRemote(hProc, reinterpret_cast<uint64_t>(mem), stub.data(), stub.size())) {
    VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
    return nullptr;
  }
  DWORD old = 0;
  VirtualProtectEx(hProc, mem, 0x1000, PAGE_EXECUTE_READ, &old);
  return mem;
}

void* WritePath(HANDLE hProc, const std::wstring& path) {
  size_t bytes = (path.size() + 1) * sizeof(wchar_t);
  void* mem = VirtualAllocEx(hProc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (!mem) return nullptr;
  if (!WriteRemote(hProc, reinterpret_cast<uint64_t>(mem), path.c_str(), bytes)) {
    VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
    return nullptr;
  }
  return mem;
}

bool Kernel32Address(uint64_t& localBase, uint64_t& remoteBase, uint64_t& fn, std::string& err) {
  HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
  if (!k32) {
    err = "kernel32.dll is not loaded in the injector";
    return false;
  }
  localBase = reinterpret_cast<uint64_t>(k32);
  TargetModule tm = FindModuleInProcess(GetCurrentProcessId(), "kernel32.dll");
  remoteBase = tm.found ? tm.base : 0;
  FARPROC p = GetProcAddress(k32, "LoadLibraryW");
  if (!p) {
    err = "LoadLibraryW not found";
    return false;
  }
  fn = reinterpret_cast<uint64_t>(p);
  return true;
}

InjectResult InjectCrt(HANDLE hProc, DWORD pid, const std::wstring& dllPath) {
  uint64_t localBase = 0, remoteBase = 0, fn = 0;
  std::string err;
  if (!Kernel32Address(localBase, remoteBase, fn, err)) return Fail("thread", err);
  TargetModule k32 = FindModuleInProcess(pid, "kernel32.dll");
  if (!k32.found) return Fail("thread", "kernel32.dll is not enumerated in the target");
  if (k32.base != localBase) return Fail("thread", "kernel32.dll base differs between injector and target");
  void* remotePath = WritePath(hProc, dllPath);
  if (!remotePath) return Fail("alloc", "VirtualAllocEx/WriteProcessMemory failed for the DLL path");
  HANDLE th = CreateRemoteThread(hProc, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(fn), remotePath, 0,
                                 nullptr);
  if (!th) {
    VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE);
    return Fail("thread", "CreateRemoteThread failed, GetLastError=" + LastErrorText());
  }
  DWORD wait = WaitForSingleObject(th, 15000);
  DWORD code = 0;
  if (wait != WAIT_OBJECT_0) {
    CloseHandle(th);
    return Fail("wait", "remote LoadLibraryW thread did not finish in 15s");
  }
  GetExitCodeThread(th, &code);
  CloseHandle(th);
  VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE);
  if (code == 0) {
    return Fail("thread", "LoadLibraryW returned NULL inside the target");
  }
  // GetExitCodeThread is 32-bit, so the real base has to come from the module
  // list rather than from LoadLibraryW's return value.
  uint64_t base = static_cast<uint32_t>(code);
  uint64_t enumerated = 0;
  if (WaitForModule(pid, ImageNameFromPath(Narrow(dllPath)), 5000, enumerated)) base = enumerated;
  InjectResult r;
  r.ok = true;
  r.base = base;
  return r;
}

bool WaitForModule(DWORD pid, const std::string& dllName, DWORD timeoutMs, uint64_t& base) {
  DWORD start = GetTickCount();
  for (;;) {
    TargetModule tm = FindModuleInProcess(pid, dllName);
    if (tm.found) {
      base = tm.base;
      return true;
    }
    if (GetTickCount() - start >= timeoutMs) return false;
    Sleep(50);
  }
}

InjectResult InjectApc(HANDLE hProc, DWORD pid, const std::wstring& dllPath) {
  uint64_t localBase = 0, remoteBase = 0, fn = 0;
  std::string err;
  if (!Kernel32Address(localBase, remoteBase, fn, err)) return Fail("thread", err);
  TargetModule k32 = FindModuleInProcess(pid, "kernel32.dll");
  if (!k32.found) return Fail("thread", "kernel32.dll is not enumerated in the target");
  if (k32.base != localBase) return Fail("thread", "kernel32.dll base differs between injector and target");
  void* remotePath = WritePath(hProc, dllPath);
  if (!remotePath) return Fail("alloc", "VirtualAllocEx/WriteProcessMemory failed for the DLL path");
  std::vector<uint8_t> stubBytes = BuildNoArgStub(fn);
  void* stub = WriteStub(hProc, stubBytes);
  if (!stub) {
    VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE);
    return Fail("alloc", "VirtualAllocEx/WriteProcessMemory failed for the APC stub");
  }
  std::vector<DWORD> threads = ListThreads(pid);
  int queued = 0;
  for (DWORD tid : threads) {
    HANDLE th = OpenThread(THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!th) continue;
    if (QueueUserAPC(reinterpret_cast<PAPCFUNC>(stub), th, reinterpret_cast<ULONG_PTR>(remotePath))) queued++;
    CloseHandle(th);
  }
  if (queued == 0) return Fail("thread", "no target thread accepted the APC");
  // Nudge GUI threads: posted messages make some loops enter an alertable wait.
  PostMessage(HWND_BROADCAST, WM_NULL, 0, 0);
  std::string dllName = ImageNameFromPath(Narrow(dllPath));
  uint64_t base = 0;
  if (!WaitForModule(pid, dllName, 8000, base)) {
    return Fail("wait", "APC was queued to " + std::to_string(queued) +
                          " threads but no thread reached an alertable wait");
  }
  InjectResult r;
  r.ok = true;
  r.base = base;
  return r;
}

InjectResult InjectHijack(HANDLE hProc, DWORD pid, const std::wstring& dllPath) {
  uint64_t localBase = 0, remoteBase = 0, fn = 0;
  std::string err;
  if (!Kernel32Address(localBase, remoteBase, fn, err)) return Fail("thread", err);
  TargetModule k32 = FindModuleInProcess(pid, "kernel32.dll");
  if (!k32.found) return Fail("thread", "kernel32.dll is not enumerated in the target");
  if (k32.base != localBase) return Fail("thread", "kernel32.dll base differs between injector and target");
  std::vector<DWORD> threads = ListThreads(pid);
  if (threads.empty()) return Fail("thread", "target has no threads");
  DWORD tid = threads.front();
  for (DWORD t : threads) {
    if (t == pid) {
      tid = t;
      break;
    }
  }
  HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
                         FALSE, tid);
  if (!th) return Fail("thread", "OpenThread failed, GetLastError=" + LastErrorText());
  if (SuspendThread(th) == (DWORD)-1) {
    CloseHandle(th);
    return Fail("thread", "SuspendThread failed, GetLastError=" + LastErrorText());
  }
  CONTEXT ctx;
  std::memset(&ctx, 0, sizeof(ctx));
  ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
  if (!GetThreadContext(th, &ctx)) {
    ResumeThread(th);
    CloseHandle(th);
    return Fail("thread", "GetThreadContext failed, GetLastError=" + LastErrorText());
  }
  void* remotePath = WritePath(hProc, dllPath);
  std::vector<uint8_t> stubBytes;
  if (remotePath) {
    stubBytes = BuildHijackStub(fn, reinterpret_cast<uint64_t>(remotePath), static_cast<uint64_t>(ctx.Rip),
                                static_cast<uint64_t>(ctx.Rsp));
  }
  void* stub = remotePath ? WriteStub(hProc, stubBytes) : nullptr;
  if (!stub) {
    ResumeThread(th);
    CloseHandle(th);
    return Fail("alloc", "VirtualAllocEx/WriteProcessMemory failed for the hijack stub");
  }
  // Keep the scratch frame inside the current stack page and 16-byte aligned.
  uint64_t newRsp = (static_cast<uint64_t>(ctx.Rsp) - 0x80ull) & ~0xFull;
  CONTEXT patched = ctx;
  patched.Rip = reinterpret_cast<DWORD64>(stub);
  patched.Rsp = newRsp;
  if (!SetThreadContext(th, &patched)) {
    ResumeThread(th);
    CloseHandle(th);
    return Fail("thread", "SetThreadContext failed, GetLastError=" + LastErrorText());
  }
  ResumeThread(th);
  CloseHandle(th);
  std::string dllName = ImageNameFromPath(Narrow(dllPath));
  uint64_t base = 0;
  if (!WaitForModule(pid, dllName, 10000, base)) {
    return Fail("wait", "hijacked thread did not finish loading the DLL in 10s");
  }
  InjectResult r;
  r.ok = true;
  r.base = base;
  return r;
}


InjectResult InjectHijackMap(HANDLE hProc, DWORD pid, const std::wstring& dllPath) {
  std::vector<uint8_t> file;
  std::string err;
  if (!ReadWholeFile(dllPath, file, err)) return Fail("map", err);
  uint32_t entryRva = PeEntryRva(file);
  if (!entryRva) return Fail("map", "DLL has no x64 entry point");
  ManualMapResult mr = ManualMapDll(hProc, pid, file, /*call_entry=*/false);
  if (!mr.ok) return Fail(mr.stage.empty() ? "map" : mr.stage.c_str(), mr.error);
  uint64_t entry = mr.base + entryRva;
  std::vector<DWORD> threads = ListThreads(pid);
  if (threads.empty()) return Fail("thread", "target has no threads");
  for (DWORD tid : threads) {
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                           THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!th) continue;
    // Only steal a thread that is actually running: a thread already suspended by
    // the loader or the anti-cheat would stay suspended after our single Resume.
    DWORD prevSuspend = SuspendThread(th);
    if (prevSuspend == (DWORD)-1 || prevSuspend != 0) {
      if (prevSuspend != (DWORD)-1) ResumeThread(th);
      CloseHandle(th);
      continue;
    }
    CONTEXT ctx;
    std::memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(th, &ctx) || !ctx.Rip) {
      ResumeThread(th);
      CloseHandle(th);
      continue;
    }
    std::vector<uint8_t> stubBytes = BuildEntryStub(entry, mr.base, static_cast<uint64_t>(ctx.Rip),
                                                    static_cast<uint64_t>(ctx.Rsp));
    void* stub = WriteStub(hProc, stubBytes);
    if (!stub) {
      ResumeThread(th);
      CloseHandle(th);
      return Fail("alloc", "VirtualAllocEx/WriteProcessMemory failed for the entry stub");
    }
    CONTEXT patched = ctx;
    patched.Rip = reinterpret_cast<DWORD64>(stub);
    patched.Rsp = (static_cast<uint64_t>(ctx.Rsp) - 0x80ull) & ~0xFull;
    std::fprintf(stderr, "diag: setctx rip=%llx rsp=%llx stub=%p\n", (unsigned long long)patched.Rip, (unsigned long long)patched.Rsp, stub);
    if (!SetThreadContext(th, &patched)) {
      DWORD e = GetLastError();
      ResumeThread(th);
      CloseHandle(th);
      return Fail("thread", "SetThreadContext failed, GetLastError=" + std::to_string(e));
    }
    ResumeThread(th);
    CloseHandle(th);
    Sleep(120);
    InjectResult r;
    r.ok = true;
    r.base = mr.base;
    r.note = mr.note;
    return r;
  }
  return Fail("thread", "no thread accepted the entry hijack");
}

// Diagnostic only: hijack a running thread and make it call kernel32!WinExec with a
// fixed command. If the marker file appears, thread-context hijacking works in the
// target and any failure of map-hijack is in the mapped image, not in the hijack.
InjectResult InjectDiagHijack(HANDLE hProc, DWORD pid) {
  // Marker goes to the caller's temp directory, not to a fixed path that may not exist.
  wchar_t tmpW[MAX_PATH] = {0};
  DWORD tn = GetTempPathW(MAX_PATH, tmpW);
  if (tn == 0 || tn >= MAX_PATH) return Fail("internal", "GetTempPathW failed");
  std::wstring markerW = std::wstring(tmpW) + L"bloxagent-hijack-ok.txt";
  std::string marker = Narrow(markerW);
  std::string cmd = "cmd /c echo hijack-ok > \"" + marker + "\"";
  size_t len = cmd.size() + 1;
  const char* cmdLine = cmd.c_str();
  void* remote = VirtualAllocEx(hProc, nullptr, 0x100, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (!remote) return Fail("alloc", "VirtualAllocEx failed for the command line");
  if (!WriteRemote(hProc, reinterpret_cast<uint64_t>(remote), cmdLine, len)) {
    return Fail("write", "WriteProcessMemory failed for the command line");
  }
  HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
  uint64_t fn = reinterpret_cast<uint64_t>(GetProcAddress(k32, "WinExec"));
  if (!fn) return Fail("internal", "kernel32!WinExec not found");
  std::vector<DWORD> threads = ListThreads(pid);
  for (DWORD tid : threads) {
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                           THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!th) continue;
    DWORD prev = SuspendThread(th);
    std::fprintf(stderr, "diag: tid %lu prev_suspend %lu\n", tid, prev);
    if (prev != 0) {
      if (prev != (DWORD)-1) ResumeThread(th);
      CloseHandle(th);
      continue;
    }
    CONTEXT ctx;
    std::memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    BOOL got = GetThreadContext(th, &ctx);
    std::fprintf(stderr, "diag: getctx=%d rip=%llx rsp=%llx err=%lu\n", (int)got, (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp, GetLastError());
    if (!got || !ctx.Rip) {
      ResumeThread(th);
      CloseHandle(th);
      continue;
    }
    std::vector<uint8_t> stubBytes = BuildTwoArgStub(fn, reinterpret_cast<uint64_t>(remote), 1,
                                                     static_cast<uint64_t>(ctx.Rip),
                                                     static_cast<uint64_t>(ctx.Rsp));
    void* stub = WriteStub(hProc, stubBytes);
    if (!stub) { ResumeThread(th); CloseHandle(th); return Fail("alloc", "stub alloc failed"); }
    CONTEXT patched = ctx;
    patched.Rip = reinterpret_cast<DWORD64>(stub);
    patched.Rsp = (static_cast<uint64_t>(ctx.Rsp) - 0x80ull) & ~0xFull;
    if (!SetThreadContext(th, &patched)) {
      DWORD e = GetLastError();
      ResumeThread(th);
      CloseHandle(th);
      return Fail("thread", "SetThreadContext failed, GetLastError=" + std::to_string(e));
    }
    ResumeThread(th);
    CloseHandle(th);
    InjectResult r;
    r.ok = true;
    r.base = reinterpret_cast<uint64_t>(remote);
    return r;
  }
  return Fail("thread", "no running thread accepted the hijack");
}


// Diagnostic: hijack a thread to a stub that writes a marker into remote memory and
// returns to the original context. No imports, no call: pure store.
InjectResult InjectDiagWrite(HANDLE hProc, DWORD pid) {
  void* marker = VirtualAllocEx(hProc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (!marker) return Fail("alloc", "VirtualAllocEx for the marker failed");
  uint64_t want = 0x600DBEEFULL;
  WriteRemote(hProc, reinterpret_cast<uint64_t>(marker), &want, sizeof(want));
  std::vector<DWORD> threads = ListThreads(pid);
  for (DWORD tid : threads) {
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                           THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!th) continue;
    DWORD prev = SuspendThread(th);
    if (prev != 0) {
      if (prev != (DWORD)-1) ResumeThread(th);
      CloseHandle(th);
      continue;
    }
    CONTEXT ctx;
    std::memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(th, &ctx) || !ctx.Rip) { ResumeThread(th); CloseHandle(th); continue; }
    std::vector<uint8_t> s;
    auto b = [&s](uint8_t v) { s.push_back(v); };
    auto imm64 = [&b](uint8_t rex, uint8_t op, uint64_t v) {
      b(rex); b(op);
      for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(v >> (8 * i)));
    };
    imm64(0x48, 0xB8, reinterpret_cast<uint64_t>(marker));   // mov rax, marker
    b(0xC7); b(0x00); b(0xEF); b(0xBE); b(0x0D); b(0x60);    // mov dword ptr [rax], 0x600DBEEF
    imm64(0x48, 0xBC, static_cast<uint64_t>(ctx.Rsp));       // mov rsp, orig_rsp
    b(0xFF); b(0x25); b(0x00); b(0x00); b(0x00); b(0x00);    // jmp qword ptr [rip+0]
    for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(static_cast<uint64_t>(ctx.Rip) >> (8 * i)));
    void* stub = WriteStub(hProc, s);
    if (!stub) { ResumeThread(th); CloseHandle(th); return Fail("alloc", "stub alloc failed"); }
    CONTEXT patched = ctx;
    patched.Rip = reinterpret_cast<DWORD64>(stub);
    if (!SetThreadContext(th, &patched)) {
      DWORD e = GetLastError();
      ResumeThread(th); CloseHandle(th);
      return Fail("thread", "SetThreadContext failed, GetLastError=" + std::to_string(e));
    }
    ResumeThread(th);
    CloseHandle(th);
    InjectResult r;
    r.ok = true;
    r.base = reinterpret_cast<uint64_t>(marker);
    return r;
  }
  return Fail("thread", "no running thread accepted the write hijack");
}


// Diagnostic: map a DLL, then hijack a running thread into a stub that marks a page,
// calls the mapped entry point, and marks the page again. Reading the two marks tells
// whether the mapped code ran and returned, ran and crashed, or never started.
InjectResult InjectDiagCall(HANDLE hProc, DWORD pid, const std::wstring& dllPath) {
  std::vector<uint8_t> file;
  std::string err;
  if (!ReadWholeFile(dllPath, file, err)) return Fail("map", err);
  uint32_t entryRva = PeEntryRva(file);
  if (!entryRva) return Fail("map", "DLL has no x64 entry point");
  ManualMapResult mr = ManualMapDll(hProc, pid, file, /*call_entry=*/false);
  if (!mr.ok) return Fail(mr.stage.empty() ? "map" : mr.stage.c_str(), mr.error);
  uint64_t entry = mr.base + entryRva;
  std::fprintf(stderr, "diag-call: base=%llx entry=%llx\n", (unsigned long long)mr.base,
               (unsigned long long)entry);
  void* marker = VirtualAllocEx(hProc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (!marker) return Fail("alloc", "marker alloc failed");
  uint64_t zero = 0;
  WriteRemote(hProc, reinterpret_cast<uint64_t>(marker), &zero, 8);
  std::vector<DWORD> threads = ListThreads(pid);
  for (DWORD tid : threads) {
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                           THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!th) continue;
    DWORD prev = SuspendThread(th);
    if (prev != 0) {
      if (prev != (DWORD)-1) ResumeThread(th);
      CloseHandle(th);
      continue;
    }
    CONTEXT ctx;
    std::memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(th, &ctx) || !ctx.Rip) { ResumeThread(th); CloseHandle(th); continue; }
    std::vector<uint8_t> s;
    auto b = [&s](uint8_t v) { s.push_back(v); };
    auto imm64 = [&b](uint8_t rex, uint8_t op, uint64_t v) {
      b(rex); b(op);
      for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(v >> (8 * i)));
    };
    imm64(0x48, 0xB8, reinterpret_cast<uint64_t>(marker));      // mov rax, marker
    b(0xC7); b(0x00); b(0xAA); b(0xAA); b(0x00); b(0x00);        // mov dword [rax], 0xAAAA
    imm64(0x48, 0xB9, mr.base);                                  // mov rcx, base
    b(0xBA); b(0x01); b(0x00); b(0x00); b(0x00);                 // mov edx, 1
    b(0x45); b(0x31); b(0xC0);                                   // xor r8d, r8d
    imm64(0x48, 0xB8, entry);                                    // mov rax, entry
    b(0xFF); b(0xD0);                                            // call rax
    imm64(0x48, 0xB8, reinterpret_cast<uint64_t>(marker));
    b(0xC7); b(0x40); b(0x04); b(0xBB); b(0xBB); b(0x00); b(0x00);  // mov dword [rax+4], 0xBBBB
    imm64(0x48, 0xBC, static_cast<uint64_t>(ctx.Rsp));
    b(0xFF); b(0x25); b(0x00); b(0x00); b(0x00); b(0x00);
    for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(static_cast<uint64_t>(ctx.Rip) >> (8 * i)));
    void* stub = WriteStub(hProc, s);
    if (!stub) { ResumeThread(th); CloseHandle(th); return Fail("alloc", "stub alloc failed"); }
    CONTEXT patched = ctx;
    patched.Rip = reinterpret_cast<DWORD64>(stub);
    patched.Rsp = (static_cast<uint64_t>(ctx.Rsp) - 0x80ull) & ~0xFull;
    if (!SetThreadContext(th, &patched)) {
      DWORD e = GetLastError();
      ResumeThread(th); CloseHandle(th);
      return Fail("thread", "SetThreadContext failed, GetLastError=" + std::to_string(e));
    }
    ResumeThread(th);
    CloseHandle(th);
    Sleep(400);
    InjectResult r;
    r.ok = true;
    r.base = reinterpret_cast<uint64_t>(marker);
    return r;
  }
  return Fail("thread", "no running thread accepted the call hijack");
}


// Map the payload and run it on a stolen thread-pool worker. The payload export
// BloxAgentRun(hinst) initialises logging, the executor and the pipe server on the
// calling thread, so nothing has to start a thread inside unbacked memory.
InjectResult InjectMapInlineOnce(HANDLE hProc, DWORD pid, const std::wstring& dllPath) {
  std::vector<uint8_t> file;
  std::string err;
  if (!ReadWholeFile(dllPath, file, err)) return Fail("map", err);
  uint32_t runRva = FindExportRva(file, "BloxAgentRun");
  if (!runRva) return Fail("map", "DLL does not export BloxAgentRun");
  ManualMapResult mr = ManualMapDll(hProc, pid, file, /*call_entry=*/false);
  if (!mr.ok) return Fail(mr.stage.empty() ? "map" : mr.stage.c_str(), mr.error);
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  uint64_t ntdllBase = reinterpret_cast<uint64_t>(ntdll);
  uint64_t ntdllEnd = ntdllBase + 0x200000;
  for (DWORD tid : ListThreads(pid)) {
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
    if (!th) continue;
    DWORD prev = SuspendThread(th);
    if (prev != 0) {
      if (prev != (DWORD)-1) ResumeThread(th);
      CloseHandle(th);
      continue;
    }
    CONTEXT ctx;
    std::memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!GetThreadContext(th, &ctx) || !ctx.Rip || (ctx.Rip >= ntdllBase && ctx.Rip < ntdllEnd)) {
      ResumeThread(th);
      CloseHandle(th);
      continue;
    }
    std::vector<uint8_t> stubBytes =
        BuildTwoArgStub(mr.base + runRva, mr.base, static_cast<uint64_t>(ctx.Rip),
                        static_cast<uint64_t>(ctx.Rip), static_cast<uint64_t>(ctx.Rsp));
    void* stub = WriteStub(hProc, stubBytes);
    if (!stub) { ResumeThread(th); CloseHandle(th); return Fail("alloc", "stub alloc failed"); }
    CONTEXT patched = ctx;
    patched.Rip = reinterpret_cast<DWORD64>(stub);
    patched.Rsp = (static_cast<uint64_t>(ctx.Rsp) - 0x80ull) & ~0xFull;
    bool okSet = SetThreadContext(th, &patched) != 0;
    ResumeThread(th);
    CloseHandle(th);
    if (!okSet) continue;
    std::fprintf(stderr, "inline-once: tid=%lu run=%llx\n", tid, (unsigned long long)(mr.base + runRva));
    InjectResult r;
    r.ok = true;
    r.base = mr.base;
    r.note = mr.note;
    return r;
  }
  return Fail("thread", "no thread accepted the inline call");
}
// spawnThread=true calls BloxAgentRunThread: the hijacked thread returns to its original
// RIP after the export returns, so the target keeps every thread it had. spawnThread=false
// calls BloxAgentRun, which keeps the stolen thread forever (needed when the target refuses
// to let a private thread run).
// Diagnostic only: drop execute rights on every section of the mapped image. It answers
// one question and one only - does the protected target kill the process because foreign
// executable memory exists, or because of *what* is in it.
static void ProtectImageRw(HANDLE hProc, uint64_t base, const std::vector<uint8_t>& file) {
  if (file.size() < 0x40) return;
  const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
  const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(file.data() + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE) return;
  const auto* sec = IMAGE_FIRST_SECTION(nt);
  for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
    if (!sec[i].Misc.VirtualSize) continue;
    DWORD old = 0;
    VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(base + sec[i].VirtualAddress)),
                     sec[i].Misc.VirtualSize, PAGE_READWRITE, &old);
  }
}

// Diagnostic: a bare page of foreign executable memory with no PE image in it at all.
// If the target dies on this, then it kills any foreign executable page and the only way
// forward is a loader-backed mapping (SEC_IMAGE) rather than VirtualAlloc.
InjectResult InjectStubOnly(HANDLE hProc, DWORD pid) {
  const SIZE_T size = 0x1000;
  void* mem = VirtualAllocEx(hProc, nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
  if (!mem) return Fail("alloc", "VirtualAllocEx failed");
  // mov eax, 1 ; ret  - never called, it only has to exist as executable code.
  const uint8_t code[] = {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
  SIZE_T wrote = 0;
  if (!WriteProcessMemory(hProc, mem, code, sizeof(code), &wrote) || wrote != sizeof(code)) {
    VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
    return Fail("write", "WriteProcessMemory failed");
  }
  InjectResult r;
  r.ok = true;
  r.base = reinterpret_cast<uint64_t>(mem);
  r.note = "foreign RWX page, no PE image";
  return r;
}


// Installs a SleepEx detour and executes no payload code at all: the detour is a handful of
// hand-assembled instructions on a page this injector allocated from an unprotected process,
// so no image of ours ever appears on a game thread's stack. Sleep() tail-jumps into SleepEx,
// so one patch covers both calls. The real first instructions are copied into the trampoline
// and the patched bytes are exactly the two whole instructions the prologue starts with.
InjectResult InjectSleepHookEx(HANDLE hProc, DWORD pid) {
  HMODULE kbLocal = GetModuleHandleW(L"KernelBase.dll");
  if (!kbLocal) return Fail("hook", "KernelBase is not loaded in this process");
  const uint64_t target = reinterpret_cast<uint64_t>(GetProcAddress(kbLocal, "SleepEx"));
  if (!target) return Fail("hook", "KernelBase!SleepEx is missing");
  bool inside = false;
  std::wstring targetName;
  for (const ModuleRange& m : ListModuleRanges(hProc)) {
    if (target >= m.base && target < m.end) {
      inside = true;
      targetName = m.name;
    }
  }
  if (!inside) return Fail("hook", "SleepEx is outside every module of the target");
  if (!inside) return Fail("hook", "SleepEx address does not fall inside the target's KernelBase");

  uint8_t prologue[8] = {0};
  SIZE_T got = 0;
  if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(target)), prologue, 8, &got) ||
      got != 8)
    return Fail("hook", "ReadProcessMemory on the prologue failed");
  const uint8_t expect[7] = {0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x5B, 0x08};
  for (int i = 0; i < 7; i++) {
    if (prologue[i] != expect[i]) return Fail("hook", "SleepEx prologue is not the expected 8-byte form");
  }

  void* page = VirtualAllocEx(hProc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
  if (!page) return Fail("hook", "VirtualAllocEx failed");
  const uint64_t p = reinterpret_cast<uint64_t>(page);
  uint8_t buf[0x60];
  std::memset(buf, 0xCC, sizeof(buf));
  // +0x00: lock inc qword [rip+0x38]   (counter at +0x40)
  buf[0] = 0xF0; buf[1] = 0x48; buf[2] = 0xFF; buf[3] = 0x05;
  const int32_t d1 = static_cast<int32_t>((p + 0x40) - (p + 8));
  std::memcpy(buf + 4, &d1, 4);
  // +0x08: jmp qword [rip+0x3A]        (trampoline pointer at +0x48)
  buf[0x08] = 0xFF; buf[0x09] = 0x25;
  const int32_t d2 = static_cast<int32_t>((p + 0x48) - (p + 0x10));
  std::memcpy(buf + 0x0A, &d2, 4);
  // +0x10: the displaced instructions, then a jump back to SleepEx+8.
  std::memcpy(buf + 0x10, prologue, 8);
  buf[0x18] = 0xE9;
  const int32_t d3 = static_cast<int32_t>((target + 8) - (p + 0x1D));
  std::memcpy(buf + 0x19, &d3, 4);
  const uint64_t zero = 0;
  const uint64_t tramp = p + 0x10;
  std::memcpy(buf + 0x40, &zero, 8);
  std::memcpy(buf + 0x48, &tramp, 8);
  if (!WriteProcessMemory(hProc, page, buf, sizeof(buf), &got) || got != sizeof(buf)) {
    VirtualFreeEx(hProc, page, 0, MEM_RELEASE);
    return Fail("hook", "WriteProcessMemory on the hook page failed");
  }

  DWORD old = 0;
  if (!VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(target)), 8,
                        PAGE_EXECUTE_READWRITE, &old)) {
    VirtualFreeEx(hProc, page, 0, MEM_RELEASE);
    return Fail("hook", "VirtualProtectEx on SleepEx failed");
  }
  uint8_t patch[8];
  patch[0] = 0xE9;
  const int32_t rel = static_cast<int32_t>(p - (target + 5));
  std::memcpy(patch + 1, &rel, 4);
  patch[5] = 0x90; patch[6] = 0x90; patch[7] = 0x90;
  bool ok = WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(target)), patch, 8, &got) &&
            got == 8;
  DWORD tmp = 0;
  VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(target)), 8, old, &tmp);
  FlushInstructionCache(hProc, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(target)), 8);
  if (!ok) {
    VirtualFreeEx(hProc, page, 0, MEM_RELEASE);
    return Fail("hook", "WriteProcessMemory on SleepEx failed");
  }
  InjectResult r;
  r.ok = true;
  r.base = p;
  r.note = "SleepEx hooked in the target, trampoline page live";
  return r;
}
InjectResult InjectMapInline(HANDLE hProc, DWORD pid, const std::wstring& dllPath, bool spawnThread,
                             const std::string& entryExport = "", bool waitForPipe = true,
                             bool freeAfter = false, bool rwAfter = false, bool useImage = false) {
  std::vector<uint8_t> file;
  std::string err;
  if (!ReadWholeFile(dllPath, file, err)) return Fail("map", err);
  const std::string entryName =
      !entryExport.empty() ? entryExport : (spawnThread ? "BloxAgentRunThread" : "BloxAgentRun");
  uint32_t runRva = FindExportRva(file, entryName.c_str());
  if (!runRva) return Fail("map", "DLL does not export " + entryName);
  ManualMapResult mr = useImage ? ImageMapDll(hProc, pid, file, dllPath)
                                : ManualMapDll(hProc, pid, file, /*call_entry=*/false);
  if (!mr.ok) return Fail(mr.stage.empty() ? "map" : mr.stage.c_str(), mr.error);

  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  uint64_t ntdllBase = reinterpret_cast<uint64_t>(ntdll);
  uint64_t ntdllEnd = ntdllBase + 0x200000;
  // The thread that owns the game window must survive: stealing it freezes the UI.
  DWORD windowThread = 0;
  struct Ctx { DWORD pid; DWORD tid; } wctx{pid, 0};
  EnumWindows(
      [](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<Ctx*>(lp);
        DWORD owner = 0;
        GetWindowThreadProcessId(hwnd, &owner);
        if (owner != c->pid) return TRUE;
        if (!IsWindowVisible(hwnd)) return TRUE;
        if (GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;
        c->tid = owner;
        return FALSE;
      },
      reinterpret_cast<LPARAM>(&wctx));
  std::wstring pipeName = L"\\\\.\\pipe\\BloxAgent." + std::to_wstring(pid);
  // Stealing the wrong thread kills the client minutes later: a hijacked thread never
  // returns to its job, and the target reacts to a worker that stopped working (measured:
  // a thread parked in Sleep for 200 s is enough to take the process down). So the sweep
  // scores candidates and takes the most disposable one - a thread that is already waiting
  // inside a system DLL - and only falls back to game code when nothing else is available.
  std::vector<ModuleRange> mods = ListModuleRanges(hProc);
  int tried = 0;
  struct Cand {
    DWORD tid;
    int score;
  };
  // A probe export has no pipe by design: one thread, one call, done. Sweeping the whole
  // thread list there would steal a dozen threads for nothing and doom the target.
  // A probe gets several passes too: a client that is sitting in a syscall on every thread
  // has no usable candidate for a moment, and failing the whole request there is wrong.
  // Many fast samples instead of a few slow ones: a render thread leaves the kernel and
  // returns every few milliseconds, and the chance to catch it there is what matters.
  for (int pass = 0; pass < (waitForPipe ? 4 : 60); pass++) {
    std::vector<Cand> cands;
    // Never a thread in ntdll/win32u: the kernel rebuilds its context on return, the payload
    // never runs, and taking a lock owner out of a wait is a good way to kill the client.
    std::vector<Cand> fallback;
    for (DWORD tid : ListThreads(pid)) {
      if (tid == wctx.tid) continue;
      HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                             THREAD_QUERY_INFORMATION, FALSE, tid);
      if (!th) continue;
      if (SuspendThread(th) == (DWORD)-1) {
        CloseHandle(th);
        continue;
      }
      CONTEXT ctx;
      std::memset(&ctx, 0, sizeof(ctx));
      ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
      bool got = GetThreadContext(th, &ctx) && ctx.Rip != 0;
      uint64_t rip = got ? static_cast<uint64_t>(ctx.Rip) : 0;
      ResumeThread(th);
      CloseHandle(th);
      if (!got) continue;
      int score = HijackScore(rip, mods);
      // A thread stopped on (or right at) a syscall instruction has its context rebuilt by
      // the kernel when the syscall returns, so the stub would never run.
      unsigned char op[2] = {0, 0};
      SIZE_T got2 = 0;
      if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(rip)), op, 2, &got2) &&
          got2 == 2 && op[0] == 0x0F && op[1] == 0x05)
        continue;
      if (score < 3) continue;  // only threads actually inside the game module
      cands.push_back(Cand{tid, score});
    }
    // Game threads first: a thread parked in some other user DLL is more likely to be
    // inside a syscall wrapper whose context the kernel rebuilds on return.
    std::sort(cands.begin(), cands.end(), [](const Cand& a, const Cand& b) {
      if (a.score != b.score) return a.score > b.score;
      return a.tid < b.tid;
    });
    for (const Cand& cand : cands) {
      HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                             THREAD_QUERY_INFORMATION, FALSE, cand.tid);
      if (!th) continue;
      DWORD prev = SuspendThread(th);
      if (prev != 0) {
        if (prev != (DWORD)-1) ResumeThread(th);
        CloseHandle(th);
        continue;
      }
      CONTEXT ctx;
      std::memset(&ctx, 0, sizeof(ctx));
      ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
      if (!GetThreadContext(th, &ctx) || !ctx.Rip) {
        ResumeThread(th);
        CloseHandle(th);
        continue;
      }
      tried++;
      const std::string picked = ModuleNameOf(static_cast<uint64_t>(ctx.Rip), mods) +
                                 " tid=" + std::to_string(cand.tid);
      uint64_t origRip = static_cast<uint64_t>(ctx.Rip);
      uint64_t origRsp = static_cast<uint64_t>(ctx.Rsp);
      std::vector<uint8_t> stubBytes = BuildTwoArgStub(mr.base + runRva, mr.base, origRip, origRip, origRsp);
      void* stub = WriteStub(hProc, stubBytes);
      if (!stub) {
        ResumeThread(th);
        CloseHandle(th);
        return Fail("alloc", "stub alloc failed");
      }
      CONTEXT patched = ctx;
      patched.Rip = reinterpret_cast<DWORD64>(stub);
      patched.Rsp = (origRsp - 0x80ull) & ~0xFull;
      if (!SetThreadContext(th, &patched)) {
        ResumeThread(th);
        CloseHandle(th);
        continue;
      }
      ResumeThread(th);
      CloseHandle(th);

      if (!waitForPipe) {
      Sleep(300);
      InjectResult r;
      r.ok = true;
      r.base = mr.base;
      r.note = "probe export " + entryName + " called once on " + picked + " (no pipe expected)";
      if (!mr.note.empty()) r.note += "; " + mr.note;
      if (rwAfter) {
        ProtectImageRw(hProc, mr.base, file);
        r.note += ", image is read/write (no execute)";
      }
      if (freeAfter) {
        // Leave no trace at all: the whole point is to see whether the leftover
        // unbacked executable image is what the protected target notices later.
        if (VirtualFreeEx(hProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(mr.base)), 0, MEM_RELEASE))
          r.note += ", image released";
        else
          r.note += ", image release failed";
      }
      return r;
    }
    for (int i = 0; i < 10; i++) {
      HANDLE probe = CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                 OPEN_EXISTING, 0, nullptr);
      if (probe != INVALID_HANDLE_VALUE) {
        CloseHandle(probe);
        InjectResult r;
        r.ok = true;
        r.base = mr.base;
        r.note = "hijacked " + picked;
        if (!mr.note.empty()) r.note += "; " + mr.note;
        return r;
      }
      if (GetLastError() != ERROR_PIPE_BUSY) Sleep(100);
      else Sleep(20);
    }
  }
  Sleep(15);
  }
  return Fail("thread", "no thread accepted the inline payload (threads tried: " +
                          std::to_string(tried) + ")");
}
InjectResult InjectManual(HANDLE hProc, DWORD pid, const std::wstring& dllPath) {
  std::vector<uint8_t> file;
  std::string err;
  if (!ReadWholeFile(dllPath, file, err)) return Fail("map", err);
  ManualMapResult mr = ManualMapDll(hProc, pid, file);
  if (!mr.ok) return Fail(mr.stage.empty() ? "map" : mr.stage.c_str(), mr.error);
  InjectResult r;
  r.ok = true;
  r.base = mr.base;
  r.note = mr.note;
  return r;
}

}  // namespace

InjectResult InjectDll(DWORD pid, const std::wstring& dllPath, const std::string& method,
                       const std::string& entryExport, bool freeAfter, bool rwAfter) {
  if (method != "manual" && method != "crt" && method != "apc" && method != "hijack" && method != "map-hijack" &&
      method != "diag-hijack" && method != "diag-write" && method != "diag-call" && method != "map-inline" &&
      method != "map-inline-thread" && method != "image-inline" && method != "diag-inline" &&
      method != "diag-stub" && method != "hook-sleepex") {
    return Fail("bad_request", "unknown method: " + method);
  }
  HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
  if (!hProc) {
    DWORD err = GetLastError();
    hProc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION |
                        PROCESS_VM_WRITE | PROCESS_VM_READ,
                        FALSE, pid);
    if (!hProc) return Fail("open_process", "OpenProcess failed, GetLastError=" + std::to_string(err));
  }
  InjectResult r = Fail("internal", "unreachable");
  if (method == "manual") {
    r = InjectManual(hProc, pid, dllPath);
  } else if (method == "crt") {
    r = InjectCrt(hProc, pid, dllPath);
  } else if (method == "apc") {
    r = InjectApc(hProc, pid, dllPath);
  } else if (method == "map-hijack") {
    r = InjectHijackMap(hProc, pid, dllPath);
  } else if (method == "diag-hijack") {
    r = InjectDiagHijack(hProc, pid);
  } else if (method == "diag-write") {
    r = InjectDiagWrite(hProc, pid);
  } else if (method == "diag-call") {
    r = InjectDiagCall(hProc, pid, dllPath);
  } else if (method == "map-inline" || method == "map-inline-thread" || method == "image-inline") {
    // Both BloxAgentRun and BloxOnce publish a pipe almost immediately, so the injector can
// verify the hijack actually ran and retry another thread when it did not.
  const bool waitsForPipe = entryExport.empty() || entryExport.compare(0, 4, "Blox") == 0;
    r = InjectMapInline(hProc, pid, dllPath, method == "map-inline-thread", entryExport, waitsForPipe,
                        freeAfter, rwAfter, method == "image-inline");
    // Small GUI processes can have every thread parked inside ntdll at the moment we
    // look, and a hijack there is discarded by the kernel. For non-Roblox targets the
    // classic remote-thread path still works, so fall back instead of failing.
    if (!r.ok && r.stage == "thread") {
      std::string name = ProcessImageName(pid);
      if (ToLowerAscii(name).find("roblox") == std::string::npos) {
        InjectResult alt = InjectManual(hProc, pid, dllPath);
        if (alt.ok) {
          alt.note = "effective_method=manual (map-inline found no runnable thread)";
          r = alt;
        }
      }
    }
  } else if (method == "hook-sleepex") {
    r = InjectSleepHookEx(hProc, pid);
  } else if (method == "diag-stub") {
    r = InjectStubOnly(hProc, pid);
  } else if (method == "diag-inline") {
    r = InjectMapInlineOnce(hProc, pid, dllPath);
  } else {
    r = InjectHijack(hProc, pid, dllPath);
  }
  CloseHandle(hProc);
  return r;
}