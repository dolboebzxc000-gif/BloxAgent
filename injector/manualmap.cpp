#include "manualmap.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

#include "proc.h"

namespace {

constexpr uint32_t kMaxImageSize = 0x40000000u;  // 1 GiB sanity limit

struct PeImage {
  const uint8_t* data = nullptr;
  size_t size = 0;
  const IMAGE_DOS_HEADER* dos = nullptr;
  const IMAGE_NT_HEADERS64* nt = nullptr;
  const IMAGE_SECTION_HEADER* secs = nullptr;
  WORD secCount = 0;
  uint32_t sizeOfImage = 0;
  uint32_t sizeOfHeaders = 0;
  uint32_t firstSectionRva = 0xFFFFFFFFu;
};

bool WriteRemote(HANDLE hProc, uint64_t addr, const void* buf, size_t n) {
  SIZE_T done = 0;
  if (!WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(addr)), buf, n, &done)) return false;
  return done == n;
}

bool ReadRemote(HANDLE hProc, uint64_t addr, void* buf, size_t n) {
  SIZE_T done = 0;
  if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(addr)), buf, n, &done)) return false;
  return done == n;
}

bool PeInit(PeImage& pe, const std::vector<uint8_t>& file, std::string& err) {
  pe.data = file.data();
  pe.size = file.size();
  if (pe.size < sizeof(IMAGE_DOS_HEADER)) {
    err = "file too small for a DOS header";
    return false;
  }
  pe.dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(pe.data);
  if (pe.dos->e_magic != IMAGE_DOS_SIGNATURE) {
    err = "bad MZ signature";
    return false;
  }
  if (pe.dos->e_lfanew <= 0 || static_cast<size_t>(pe.dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > pe.size) {
    err = "e_lfanew points outside the file";
    return false;
  }
  pe.nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(pe.data + pe.dos->e_lfanew);
  if (pe.nt->Signature != IMAGE_NT_SIGNATURE) {
    err = "bad PE signature";
    return false;
  }
  if (pe.nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
    err = "not an x64 image";
    return false;
  }
  if (pe.nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    err = "optional header is not PE32+";
    return false;
  }
  pe.sizeOfImage = pe.nt->OptionalHeader.SizeOfImage;
  pe.sizeOfHeaders = pe.nt->OptionalHeader.SizeOfHeaders;
  pe.secCount = pe.nt->FileHeader.NumberOfSections;
  if (pe.secCount == 0 || pe.secCount > 96) {
    err = "bad section count";
    return false;
  }
  if (pe.sizeOfImage == 0 || pe.sizeOfImage > kMaxImageSize) {
    err = "bad SizeOfImage";
    return false;
  }
  pe.secs = IMAGE_FIRST_SECTION(pe.nt);
  if (reinterpret_cast<const uint8_t*>(pe.secs + pe.secCount) > pe.data + pe.size) {
    err = "section table outside the file";
    return false;
  }
  for (WORD i = 0; i < pe.secCount; i++) {
    const IMAGE_SECTION_HEADER& s = pe.secs[i];
    uint64_t end = static_cast<uint64_t>(s.VirtualAddress) + s.Misc.VirtualSize;
    if (end > pe.sizeOfImage + 0x1000ull) {
      err = "section extends past SizeOfImage";
      return false;
    }
    if (s.SizeOfRawData != 0) {
      if (static_cast<uint64_t>(s.PointerToRawData) + s.SizeOfRawData > pe.size) {
        err = "section raw data outside the file";
        return false;
      }
      if (static_cast<uint64_t>(s.VirtualAddress) + s.SizeOfRawData > pe.sizeOfImage) {
        err = "section raw data does not fit the image";
        return false;
      }
    }
    if (s.VirtualAddress < pe.firstSectionRva) pe.firstSectionRva = s.VirtualAddress;
  }
  if (pe.sizeOfHeaders == 0 || pe.sizeOfHeaders > pe.sizeOfImage || pe.sizeOfHeaders > pe.size) {
    err = "bad SizeOfHeaders";
    return false;
  }
  return true;
}

const uint8_t* PeRva(const PeImage& pe, uint32_t rva, uint32_t need) {
  if (rva < pe.sizeOfHeaders) {
    if (static_cast<uint64_t>(rva) + need > pe.sizeOfHeaders) return nullptr;
    if (static_cast<uint64_t>(rva) + need > pe.size) return nullptr;
    return pe.data + rva;
  }
  for (WORD i = 0; i < pe.secCount; i++) {
    const IMAGE_SECTION_HEADER& s = pe.secs[i];
    uint32_t vsize = s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
    if (rva < s.VirtualAddress) continue;
    uint32_t off = rva - s.VirtualAddress;
    if (off >= vsize) continue;
    if (static_cast<uint64_t>(off) + need > s.SizeOfRawData) return nullptr;
    uint64_t fileOff = static_cast<uint64_t>(s.PointerToRawData) + off;
    if (fileOff + need > pe.size) return nullptr;
    return pe.data + fileOff;
  }
  return nullptr;
}

bool FindExportRva(const PeImage& pe, const char* want, uint32_t& outRva) {
  const IMAGE_DATA_DIRECTORY& dir = pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
  if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return false;
  const IMAGE_EXPORT_DIRECTORY* exp =
      reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(PeRva(pe, dir.VirtualAddress, sizeof(IMAGE_EXPORT_DIRECTORY)));
  if (!exp) return false;
  if (exp->NumberOfNames > 4096 || exp->NumberOfFunctions > 65536) return false;
  const uint32_t* names = reinterpret_cast<const uint32_t*>(
      PeRva(pe, exp->AddressOfNames, exp->NumberOfNames * sizeof(uint32_t)));
  const uint16_t* ords = reinterpret_cast<const uint16_t*>(
      PeRva(pe, exp->AddressOfNameOrdinals, exp->NumberOfNames * sizeof(uint16_t)));
  const uint32_t* funcs = reinterpret_cast<const uint32_t*>(
      PeRva(pe, exp->AddressOfFunctions, exp->NumberOfFunctions * sizeof(uint32_t)));
  if (!names || !ords || !funcs) return false;
  for (uint32_t i = 0; i < exp->NumberOfNames; i++) {
    const char* nm = reinterpret_cast<const char*>(PeRva(pe, names[i], 1));
    if (!nm) continue;
    if (std::strncmp(nm, want, 63) != 0) continue;
    uint16_t ord = ords[i];
    if (ord >= exp->NumberOfFunctions) return false;
    outRva = funcs[ord];
    return outRva != 0;
  }
  return false;
}

bool ApplyRelocations(HANDLE hProc, const PeImage& pe, uint64_t remoteBase, std::string& err, uint32_t& applied) {
  const IMAGE_DATA_DIRECTORY& dir = pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
  if (!dir.VirtualAddress || dir.Size == 0) return true;
  const uint8_t* rel = PeRva(pe, dir.VirtualAddress, dir.Size);
  if (!rel) {
    err = "relocation directory outside the image";
    return false;
  }
  uint64_t delta = remoteBase - pe.nt->OptionalHeader.ImageBase;
  uint32_t off = 0;
  while (off + sizeof(IMAGE_BASE_RELOCATION) <= dir.Size) {
    const IMAGE_BASE_RELOCATION* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(rel + off);
    if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || off + blk->SizeOfBlock > dir.Size) {
      err = "corrupt relocation block";
      return false;
    }
    uint32_t count = (blk->SizeOfBlock - (uint32_t)sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
    const uint16_t* entries = reinterpret_cast<const uint16_t*>(blk + 1);
    for (uint32_t i = 0; i < count; i++) {
      uint32_t type = entries[i] >> 12;
      uint32_t roff = entries[i] & 0x0FFF;
      if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
      if (type != IMAGE_REL_BASED_DIR64) {
        err = "unsupported relocation type";
        return false;
      }
      uint64_t rva = static_cast<uint64_t>(blk->VirtualAddress) + roff;
      if (rva + 8 > pe.sizeOfImage) {
        err = "relocation points outside the image";
        return false;
      }
      if (delta != 0) {
        uint64_t value = 0;
        if (!ReadRemote(hProc, remoteBase + rva, &value, sizeof(value))) {
          err = "ReadProcessMemory failed on a relocation";
          return false;
        }
        value += delta;
        if (!WriteRemote(hProc, remoteBase + rva, &value, sizeof(value))) {
          err = "WriteProcessMemory failed on a relocation";
          return false;
        }
      }
      applied++;
    }
    off += blk->SizeOfBlock;
  }
  return true;
}

bool ApplyImports(HANDLE hProc, DWORD pid, const PeImage& pe, uint64_t remoteBase, std::string& err) {
  const IMAGE_DATA_DIRECTORY& dir = pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (!dir.VirtualAddress || dir.Size == 0) return true;
  const IMAGE_IMPORT_DESCRIPTOR* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
      PeRva(pe, dir.VirtualAddress, sizeof(IMAGE_IMPORT_DESCRIPTOR)));
  if (!desc) {
    err = "import directory outside the image";
    return false;
  }
  for (int d = 0; d < 256 && desc[d].Name != 0; d++) {
    const char* dllName = reinterpret_cast<const char*>(PeRva(pe, desc[d].Name, 1));
    if (!dllName) {
      err = "import module name outside the image";
      return false;
    }
    uint64_t localBase = reinterpret_cast<uint64_t>(GetModuleHandleA(dllName));
    if (!localBase) {
      HMODULE hm = LoadLibraryA(dllName);
      localBase = reinterpret_cast<uint64_t>(hm);
    }
    if (!localBase) {
      err = std::string("cannot load ") + dllName + " locally";
      return false;
    }
    TargetModule tm = FindModuleInProcess(pid, dllName);
    if (!tm.found) {
      err = std::string("import module is not loaded in the target: ") + dllName;
      return false;
    }
    if (tm.base != localBase) {
      err = std::string("base mismatch for ") + dllName;
      return false;
    }
    const IMAGE_THUNK_DATA64* thunk = reinterpret_cast<const IMAGE_THUNK_DATA64*>(
        PeRva(pe, desc[d].FirstThunk, sizeof(IMAGE_THUNK_DATA64)));
    const IMAGE_THUNK_DATA64* oft = desc[d].OriginalFirstThunk
        ? reinterpret_cast<const IMAGE_THUNK_DATA64*>(PeRva(pe, desc[d].OriginalFirstThunk, sizeof(IMAGE_THUNK_DATA64)))
        : thunk;
    if (!thunk || !oft) {
      err = "import thunk table outside the image";
      return false;
    }
    for (uint32_t i = 0; thunk[i].u1.Function != 0; i++) {
      if (i > 65536) {
        err = "import thunk table does not terminate";
        return false;
      }
      uint64_t target = 0;
      if (oft[i].u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
        FARPROC p = GetProcAddress(reinterpret_cast<HMODULE>(static_cast<uintptr_t>(localBase)),
                                   MAKEINTRESOURCEA(static_cast<WORD>(oft[i].u1.Ordinal & 0xFFFF)));
        if (!p) {
          err = std::string("unresolved ordinal in ") + dllName;
          return false;
        }
        target = reinterpret_cast<uint64_t>(p);
      } else {
        const IMAGE_IMPORT_BY_NAME* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
            PeRva(pe, static_cast<uint32_t>(oft[i].u1.AddressOfData), sizeof(IMAGE_IMPORT_BY_NAME)));
        if (!ibn) {
          err = "import name outside the image";
          return false;
        }
        FARPROC p = GetProcAddress(reinterpret_cast<HMODULE>(static_cast<uintptr_t>(localBase)),
                                   reinterpret_cast<const char*>(ibn->Name));
        if (!p) {
          err = std::string("unresolved import: ") + dllName + "!" + reinterpret_cast<const char*>(ibn->Name);
          return false;
        }
        target = reinterpret_cast<uint64_t>(p);
      }
      uint64_t iat = remoteBase + desc[d].FirstThunk + static_cast<uint64_t>(i) * sizeof(uint64_t);
      if (!WriteRemote(hProc, iat, &target, sizeof(target))) {
        err = "WriteProcessMemory failed on the import address table";
        return false;
      }
    }
  }
  return true;
}

std::vector<uint64_t> CollectTlsCallbacks(const PeImage& pe, uint64_t remoteBase) {
  std::vector<uint64_t> out;
  const IMAGE_DATA_DIRECTORY& dir = pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
  if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_TLS_DIRECTORY64)) return out;
  const IMAGE_TLS_DIRECTORY64* tls =
      reinterpret_cast<const IMAGE_TLS_DIRECTORY64*>(PeRva(pe, dir.VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY64)));
  if (!tls || !tls->AddressOfCallBacks) return out;
  uint64_t preferred = pe.nt->OptionalHeader.ImageBase;
  if (tls->AddressOfCallBacks < preferred) return out;
  uint64_t rva = tls->AddressOfCallBacks - preferred;
  if (rva >= pe.sizeOfImage) return out;
  for (uint32_t i = 0; i < 64; i++) {
    uint64_t slotRva = rva + static_cast<uint64_t>(i) * sizeof(uint64_t);
    if (slotRva + 8 > pe.sizeOfImage) break;
    const uint64_t* slot = reinterpret_cast<const uint64_t*>(PeRva(pe, static_cast<uint32_t>(slotRva), 8));
    if (!slot) break;
    uint64_t cb = *slot;
    if (!cb) break;
    if (cb < preferred) continue;
    out.push_back(remoteBase + (cb - preferred));
  }
  return out;
}

std::vector<uint8_t> BuildCallStub(uint64_t fn, uint64_t a1, uint64_t a2, uint64_t a3) {
  std::vector<uint8_t> s;
  auto b = [&s](uint8_t v) { s.push_back(v); };
  auto imm64 = [&b](uint8_t rex, uint8_t op, uint64_t v) {
    b(rex);
    b(op);
    for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(v >> (8 * i)));
  };
  b(0x48); b(0x83); b(0xEC); b(0x28);
  imm64(0x48, 0xB9, a1);
  imm64(0x48, 0xBA, a2);
  imm64(0x49, 0xB8, a3);
  imm64(0x48, 0xB8, fn);
  b(0xFF); b(0xD0);
  b(0x48); b(0x83); b(0xC4); b(0x28);
  b(0xC3);
  return s;
}

DWORD ProtFromSection(DWORD ch) {
  bool exec = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
  bool read = (ch & IMAGE_SCN_MEM_READ) != 0;
  bool write = (ch & IMAGE_SCN_MEM_WRITE) != 0;
  if (exec) {
    if (write) return PAGE_EXECUTE_READWRITE;
    if (read) return PAGE_EXECUTE_READ;
    return PAGE_EXECUTE;
  }
  if (write) return PAGE_READWRITE;
  if (read) return PAGE_READONLY;
  return PAGE_READONLY;
}

uint64_t AlignUp(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }
uint64_t AlignDown(uint64_t v, uint64_t a) { return v & ~(a - 1); }

constexpr uint32_t kPage = 0x1000;
constexpr ULONG kThreadHideFromDebugger = 0x00000004UL;  // THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER

// Stub and TLS threads are started through NtCreateThreadEx with the hide-from-debugger
// flag, so a debugger attached to the target does not get an event for them. The flag does
// not remove the thread from the thread list - that would need kernel access and is not
// claimed here.
HANDLE CreateHiddenThread(HANDLE hProc, uint64_t start, uint64_t arg) {
  typedef LONG(NTAPI * NtCreateThreadExFn)(PHANDLE, ACCESS_MASK, void*, HANDLE, void*, void*, ULONG,
                                           SIZE_T, SIZE_T, SIZE_T, void*);
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll) {
    auto fn = reinterpret_cast<NtCreateThreadExFn>(
        reinterpret_cast<void*>(GetProcAddress(ntdll, "NtCreateThreadEx")));
    if (fn) {
      HANDLE th = nullptr;
      LONG st = fn(&th, THREAD_ALL_ACCESS, nullptr, hProc,
                   reinterpret_cast<void*>(static_cast<uintptr_t>(start)),
                   reinterpret_cast<void*>(static_cast<uintptr_t>(arg)), kThreadHideFromDebugger,
                   0, 0, 0, nullptr);
      if (st == 0 && th) return th;
    }
  }
  return CreateRemoteThread(hProc, nullptr, 0,
                            reinterpret_cast<LPTHREAD_START_ROUTINE>(static_cast<uintptr_t>(start)),
                            reinterpret_cast<void*>(static_cast<uintptr_t>(arg)), 0, nullptr);
}

// One stub page, one thread, one join. The page is allocated RW and only then made RX, so
// the target never holds an RWX page because of us. On timeout the page is left alone on
// purpose: freeing memory a live thread may still execute turns a hang into an AV.
bool RunRemoteStub(HANDLE hProc, const std::vector<uint8_t>& stub, DWORD& exitCode, DWORD timeoutMs,
                   std::string& err, bool* leaked = nullptr) {
  if (leaked) *leaked = false;
  void* mem = VirtualAllocEx(hProc, nullptr, kPage, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (!mem) {
    err = "VirtualAllocEx for the stub failed";
    return false;
  }
  exitCode = 0;
  if (!WriteRemote(hProc, reinterpret_cast<uint64_t>(mem), stub.data(), stub.size())) {
    err = "WriteProcessMemory for the stub failed";
    VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
    return false;
  }
  DWORD old = 0;
  if (!VirtualProtectEx(hProc, mem, kPage, PAGE_EXECUTE_READ, &old)) {
    err = "VirtualProtectEx(RX) for the stub failed";
    VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
    return false;
  }
  HANDLE th = CreateHiddenThread(hProc, reinterpret_cast<uint64_t>(mem), 0);
  if (!th) {
    err = "remote thread creation failed, GetLastError=" + std::to_string(GetLastError());
    VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
    return false;
  }
  const DWORD wait = WaitForSingleObject(th, timeoutMs);
  const bool exited = wait == WAIT_OBJECT_0;
  bool ok = exited;
  if (!exited) {
    err = "remote thread did not finish";
    if (leaked) *leaked = true;
  } else if (!GetExitCodeThread(th, &exitCode)) {
    err = "GetExitCodeThread failed";
    ok = false;
  }
  CloseHandle(th);
  if (exited) VirtualFreeEx(hProc, mem, 0, MEM_RELEASE);
  return ok;
}

// Calls every TLS callback in one thread with the DllMain signature. One thread and one
// stub page for the whole list, and both are gone before this returns.
std::vector<uint8_t> BuildTlsStub(const std::vector<uint64_t>& callbacks, uint64_t hinst) {
  std::vector<uint8_t> s;
  auto b = [&s](uint8_t v) { s.push_back(v); };
  auto imm64 = [&b](uint8_t rex, uint8_t op, uint64_t v) {
    b(rex);
    b(op);
    for (int i = 0; i < 8; i++) b(static_cast<uint8_t>(v >> (8 * i)));
  };
  b(0x48); b(0x83); b(0xEC); b(0x28);  // sub rsp, 0x28 (shadow space + alignment)
  for (uint64_t cb : callbacks) {
    imm64(0x48, 0xB9, hinst);                     // mov rcx, hinst
    b(0xBA); b(0x01); b(0x00); b(0x00); b(0x00);  // mov edx, DLL_PROCESS_ATTACH
    b(0x45); b(0x31); b(0xC0);                    // xor r8d, r8d
    imm64(0x48, 0xB8, cb);                        // mov rax, callback
    b(0xFF); b(0xD0);                             // call rax
  }
  b(0x48); b(0x83); b(0xC4); b(0x28);
  b(0xC3);
  return s;
}

struct ProtectStats {
  uint32_t pages = 0;       // pages in the image
  uint32_t uncovered = 0;   // pages no section claims (they used to stay RWX)
  uint32_t rwx_after = 0;   // pages still RWX after the sweep (must be 0)
};

// Applies the section protections page by page and then sweeps the whole image: any page
// no section claims is downgraded to read-only instead of keeping the allocation's
// protection, and any RWX the table asked for is clamped to RX. The result is verified with
// VirtualQueryEx, not assumed.
bool ApplySectionProtections(HANDLE hProc, const PeImage& pe, uint64_t base, ProtectStats& st,
                             std::string& err) {
  const uint32_t pages = static_cast<uint32_t>((pe.sizeOfImage + kPage - 1) / kPage);
  if (pages == 0) {
    err = "image has no pages";
    return false;
  }
  std::vector<DWORD> want(pages, PAGE_READONLY);
  std::vector<bool> claimed(pages, false);
  for (WORD i = 0; i < pe.secCount; i++) {
    const IMAGE_SECTION_HEADER& s = pe.secs[i];
    uint32_t vsize = s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
    if (vsize == 0) continue;
    if (static_cast<uint64_t>(s.VirtualAddress) >= pe.sizeOfImage) continue;
    DWORD prot = ProtFromSection(s.Characteristics);
    if (prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY) {
      prot = PAGE_EXECUTE_READ;  // no RWX anywhere in a mapped payload
    }
    const uint32_t first = s.VirtualAddress / kPage;
    const uint32_t last = static_cast<uint32_t>(
        std::min<uint64_t>(static_cast<uint64_t>(s.VirtualAddress) + vsize - 1, pe.sizeOfImage - 1) / kPage);
    for (uint32_t p = first; p <= last && p < pages; p++) {
      want[p] = prot;
      claimed[p] = true;
    }
  }
  for (uint32_t p = 0; p < pages; p++) {
    if (!claimed[p]) st.uncovered++;  // no section claims them: they must not inherit RWX
  }
  for (uint32_t p = 0; p < pages;) {
    uint32_t q = p + 1;
    while (q < pages && want[q] == want[p]) q++;
    DWORD old = 0;
    if (!VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(base + static_cast<uint64_t>(p) * kPage)),
                          static_cast<SIZE_T>(q - p) * kPage, want[p], &old)) {
      err = "VirtualProtectEx failed on an image page";
      return false;
    }
    p = q;
  }
  st.pages = pages;
  for (uint32_t p = 0; p < pages;) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQueryEx(hProc, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(base + static_cast<uint64_t>(p) * kPage)),
                        &mbi, sizeof mbi)) {
      p++;
      continue;
    }
    DWORD prot = mbi.Protect & 0xFF;
    uint32_t span = static_cast<uint32_t>(mbi.RegionSize / kPage);
    if (span == 0) span = 1;
    if (prot == PAGE_EXECUTE_READWRITE || prot == PAGE_EXECUTE_WRITECOPY) {
      DWORD old = 0;
      VirtualProtectEx(hProc,
                       reinterpret_cast<LPVOID>(static_cast<uintptr_t>(base + static_cast<uint64_t>(p) * kPage)),
                       static_cast<SIZE_T>(span) * kPage, PAGE_EXECUTE_READ, &old);
      st.rwx_after++;
    }
    p += span;
  }
  return true;
}

// Zeroes [0, min(SizeOfHeaders, first section)) and leaves it readable. SizeOfHeaders is
// covered by construction: the wipe length is the page-aligned header size, capped at the
// first section so a section is never touched. PAGE_NOACCESS is not used because the payload
// probes its own DOS header (dllmain's seh_init) and a fault there is fatal, while zeroes
// simply make that probe return early.
bool WipeHeaders(HANDLE hProc, const PeImage& pe, uint64_t base, uint64_t& wiped, std::string& err) {
  wiped = 0;
  const uint64_t headerPages = AlignUp(pe.sizeOfHeaders, kPage);
  const uint64_t limit = pe.firstSectionRva ? pe.firstSectionRva : headerPages;
  uint64_t len = std::min(headerPages, limit);
  if (len > pe.sizeOfImage) len = pe.sizeOfImage;
  if (len == 0) return true;
  // The pages are already read-only by the time the wipe runs (ApplySectionProtections ran
  // first), so they are opened for writing explicitly and closed again below. This is also
  // why the wipe stays a separate step instead of riding on the allocation's rights.
  DWORD old = 0;
  if (!VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(base)),
                        static_cast<SIZE_T>(len), PAGE_READWRITE, &old)) {
    err = "VirtualProtectEx(RW) for the header wipe failed";
    return false;
  }
  std::vector<uint8_t> zero(static_cast<size_t>(std::min<uint64_t>(len, kPage)), 0);
  for (uint64_t off = 0; off < len; off += kPage) {
    const size_t chunk = static_cast<size_t>(std::min<uint64_t>(kPage, len - off));
    if (!WriteRemote(hProc, base + off, zero.data(), chunk)) {
      err = "WriteProcessMemory failed while wiping the headers";
      return false;
    }
  }
  DWORD back = 0;
  if (!VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(base)),
                        static_cast<SIZE_T>(len), PAGE_READONLY, &back)) {
    err = "VirtualProtectEx(R) after the header wipe failed";
    return false;
  }
  wiped = len;
  return true;
}

// x64 unwinding only walks .pdata of images the loader registered, and a manual map has no
// LDR entry. Without this the first AV inside the payload unwinds into nothing. The table
// is registered by an in-target call to RtlAddFunctionTable, exactly as dllmain's seh_init
// would if the headers were still intact.
void RegisterFunctionTable(HANDLE hProc, DWORD pid, const PeImage& pe, uint64_t base, std::string& note) {
  const IMAGE_DATA_DIRECTORY& dir = pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
  if (!dir.VirtualAddress || dir.Size < sizeof(RUNTIME_FUNCTION)) {
    note = "pdata=none";
    return;
  }
  HMODULE ntdllLocal = GetModuleHandleW(L"ntdll.dll");
  if (!ntdllLocal) {
    note = "pdata=no-ntdll";
    return;
  }
  uint64_t localFn = reinterpret_cast<uint64_t>(GetProcAddress(ntdllLocal, "RtlAddFunctionTable"));
  if (!localFn) {
    note = "pdata=no-api";
    return;
  }
  TargetModule tm = FindModuleInProcess(pid, "ntdll.dll");
  if (!tm.found || tm.base != reinterpret_cast<uint64_t>(ntdllLocal)) {
    note = "pdata=base-mismatch";
    return;
  }
  const uint32_t count = static_cast<uint32_t>(dir.Size / sizeof(RUNTIME_FUNCTION));
  std::vector<uint8_t> stub = BuildCallStub(localFn, base + dir.VirtualAddress, count, base);
  DWORD code = 0;
  std::string err;
  if (!RunRemoteStub(hProc, stub, code, 5000, err) || code == 0) {
    note = "pdata=register-failed";
    return;
  }
  note = "pdata=registered:" + std::to_string(count);
}

}  // namespace

// Image map through the kernel: NtCreateSection(SEC_IMAGE) + NtMapViewOfSection in the
// target. The resulting region is MEM_IMAGE backed by bloxagent.dll on disk, exactly like
// a module the loader brought in, instead of a private VirtualAlloc block. That distinction
// is what a protected target scans for: the same payload left as private executable memory
// gets the process killed ~2-5 minutes later, while an image mapping looks like a DLL.
// Relocations and the IAT are still applied by hand - SEC_IMAGE alone does not do them.
ManualMapResult ImageMapDll(HANDLE hProc, DWORD pid, const std::vector<uint8_t>& file,
                            const std::wstring& dllPath) {
  ManualMapResult res;
  PeImage pe;
  std::string err;
  if (!PeInit(pe, file, err)) {
    res.stage = "map";
    res.error = err;
    return res;
  }
  typedef LONG NTSTATUS;
  typedef NTSTATUS(NTAPI * NtCreateSectionFn)(PHANDLE, ACCESS_MASK, void*, void*, ULONG, ULONG, HANDLE);
  typedef NTSTATUS(NTAPI * NtMapViewOfSectionFn)(HANDLE, HANDLE, void**, ULONG_PTR, SIZE_T, void*, SIZE_T*, ULONG, ULONG, ULONG);
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  auto ntCreate = reinterpret_cast<NtCreateSectionFn>(reinterpret_cast<void*>(
      GetProcAddress(ntdll, "NtCreateSection")));
  auto ntMap = reinterpret_cast<NtMapViewOfSectionFn>(reinterpret_cast<void*>(
      GetProcAddress(ntdll, "NtMapViewOfSection")));
  if (!ntCreate || !ntMap) {
    res.stage = "map";
    res.error = "ntdll is missing NtCreateSection/NtMapViewOfSection";
    return res;
  }
  HANDLE hFile = CreateFileW(dllPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (hFile == INVALID_HANDLE_VALUE) {
    res.stage = "map";
    res.error = "CreateFileW failed, GetLastError=" + std::to_string(GetLastError());
    return res;
  }
  HANDLE hSec = nullptr;
  NTSTATUS st = ntCreate(&hSec, SECTION_ALL_ACCESS, nullptr, nullptr, PAGE_READONLY,
                         SEC_IMAGE, hFile);
  CloseHandle(hFile);
  if (st != 0) {
    res.stage = "map";
    res.error = "NtCreateSection(SEC_IMAGE) failed, status=" + std::to_string(static_cast<long long>(static_cast<uint32_t>(st)));
    return res;
  }
  void* remote = nullptr;
  SIZE_T viewSize = 0;
  // PAGE_READWRITE for the first pass: relocations and the IAT have to be written while
  // the view is writable, the per-section protections go in afterwards.
  st = ntMap(hSec, hProc, &remote, 0, 0, nullptr, &viewSize, 2 /*ViewUnmap*/, 0, PAGE_READWRITE);
  CloseHandle(hSec);
  if (st != 0 || !remote) {
    res.stage = "alloc";
    res.error = "NtMapViewOfSection failed, status=" + std::to_string(static_cast<long long>(static_cast<uint32_t>(st)));
    return res;
  }
  uint64_t remoteBase = reinterpret_cast<uint64_t>(remote);
  auto fail = [&](const char* stage, const std::string& msg) {
    res.stage = stage;
    res.error = msg;
    res.base = remoteBase;
    return res;
  };
  // The image section dictates its own protections, so the view is made writable as a whole
  // for the relocation and IAT pass - write-only, never RWX: no code runs during that window.
  // ApplySectionProtections then puts the real rights back and verifies them.
  DWORD wholeOld = 0;
  if (!VirtualProtectEx(hProc, remote, pe.sizeOfImage, PAGE_READWRITE, &wholeOld)) {
    return fail("protect", "VirtualProtectEx(RW) on the image view failed");
  }
  if (remoteBase != static_cast<uint64_t>(pe.nt->OptionalHeader.ImageBase)) {
    uint32_t relocs = 0;
    if (!ApplyRelocations(hProc, pe, remoteBase, err, relocs)) return fail("relocs", err);
  }
  if (!ApplyImports(hProc, pid, pe, remoteBase, err)) return fail("imports", err);
  ProtectStats pstats;
  if (!ApplySectionProtections(hProc, pe, remoteBase, pstats, err)) return fail("protect", err);
  std::string pdataNote;
  RegisterFunctionTable(hProc, pid, pe, remoteBase, pdataNote);
  char noteBuf[240];
  std::snprintf(noteBuf, sizeof noteBuf,
                "map=image pages=%u uncovered=%u rwx=%u headers=kept(image) %s", pstats.pages,
                pstats.uncovered, pstats.rwx_after, pdataNote.c_str());
  res.note = noteBuf;
  res.ok = true;
  res.base = remoteBase;
  return res;
}

ManualMapResult ManualMapDll(HANDLE hProc, DWORD pid, const std::vector<uint8_t>& file, bool call_entry) {
  ManualMapResult res;
  PeImage pe;
  std::string err;
  if (!PeInit(pe, file, err)) {
    res.stage = "map";
    res.error = err;
    return res;
  }
  // W^X from the first instruction: the image is allocated writable but NOT executable, all
  // of the patching happens there, and execute rights are handed out per section afterwards.
  // The previous order allocated the whole image PAGE_EXECUTE_READWRITE and only narrowed it
  // at the end of the mapping, so the target held 30 RWX pages for the whole map.
  void* remote = VirtualAllocEx(hProc, nullptr, pe.sizeOfImage, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (!remote) {
    res.stage = "alloc";
    res.error = "VirtualAllocEx failed, GetLastError=" + std::to_string(GetLastError());
    return res;
  }
  uint64_t remoteBase = reinterpret_cast<uint64_t>(remote);
  auto fail = [&](const char* stage, const std::string& msg) {
    VirtualFreeEx(hProc, remote, 0, MEM_RELEASE);
    res.stage = stage;
    res.error = msg;
    return res;
  };
  if (!WriteRemote(hProc, remoteBase, pe.data, pe.sizeOfHeaders)) {
    return fail("map", "WriteProcessMemory failed on the PE headers");
  }
  for (WORD i = 0; i < pe.secCount; i++) {
    const IMAGE_SECTION_HEADER& s = pe.secs[i];
    if (s.SizeOfRawData == 0) continue;
    if (!WriteRemote(hProc, remoteBase + s.VirtualAddress, pe.data + s.PointerToRawData, s.SizeOfRawData)) {
      return fail("map", std::string("WriteProcessMemory failed on section ") + reinterpret_cast<const char*>(s.Name));
    }
  }
  uint32_t relocs = 0;
  if (!ApplyRelocations(hProc, pe, remoteBase, err, relocs)) {
    return fail("map", err);
  }
  if (!ApplyImports(hProc, pid, pe, remoteBase, err)) {
    return fail("imports", err);
  }
  std::vector<uint64_t> tlsCallbacks = CollectTlsCallbacks(pe, remoteBase);
  ProtectStats pstats;
  if (!ApplySectionProtections(hProc, pe, remoteBase, pstats, err)) {
    return fail("protect", err);
  }
  std::string pdataNote;
  RegisterFunctionTable(hProc, pid, pe, remoteBase, pdataNote);
  uint64_t wiped = 0;
  if (!WipeHeaders(hProc, pe, remoteBase, wiped, err)) {
    return fail("map", err);
  }
  // Every TLS callback runs inside one stub thread that is joined and freed here: the old
  // loop started a separate thread per callback and left the stub page allocated whenever
  // the join timed out.
  if (!tlsCallbacks.empty()) {
    std::vector<uint8_t> stub = BuildTlsStub(tlsCallbacks, remoteBase);
    DWORD code = 0;
    bool leaked = false;
    if (!RunRemoteStub(hProc, stub, code, 5000, err, &leaked)) {
      std::string msg = "TLS callback failed: " + err;
      if (leaked) msg += " (stub page left live)";
      return fail("thread", msg);
    }
  }
  char noteBuf[256];
  std::snprintf(noteBuf, sizeof noteBuf,
                "alloc=rw pages=%u uncovered=%u rwx_ever=0 rwx=%u wiped=%llx tls=%u %s",
                pstats.pages, pstats.uncovered, pstats.rwx_after,
                static_cast<unsigned long long>(wiped), static_cast<unsigned>(tlsCallbacks.size()),
                pdataNote.c_str());
  res.note = noteBuf;
  if (!call_entry) {
    res.ok = true;
    res.base = remoteBase;
    return res;
  }
  uint32_t entryRva = 0;
  if (!FindExportRva(pe, "BloxAgentEntry", entryRva)) {
    return fail("map", "export BloxAgentEntry not found in the payload");
  }
  std::vector<uint8_t> stub = BuildCallStub(remoteBase + entryRva, remoteBase, 1, 0);
  DWORD code = 0;
  if (!RunRemoteStub(hProc, stub, code, 20000, err)) {
    return fail("thread", err);
  }
  if (code == 0) {
    return fail("thread", "BloxAgentEntry returned FALSE");
  }
  res.ok = true;
  res.base = remoteBase;
  return res;
}