#pragma once

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

struct ManualMapResult {
  bool ok = false;
  std::string stage;
  std::string error;
  uint64_t base = 0;
  // What the map actually did: page count, uncovered pages, RWX left, header bytes wiped,
  // TLS callbacks run, .pdata registration result. Filled on success, empty on failure.
  std::string note;
};

// Full x64 manual map of an already-read PE file: alloc, write headers and
// sections, relocations, imports (base delta against the local copy of every
// system DLL, with a base equality check against the target), TLS callbacks,
// per-section protections, header wipe, then a shellcode stub that calls
// BloxAgentEntry (the DllMain body).
// call_entry=false maps the image and runs TLS callbacks but does not call
// BloxAgentEntry: the caller drives the payload itself (map-inline hijack).
ManualMapResult ManualMapDll(HANDLE hProc, DWORD pid, const std::vector<uint8_t>& file,
                             bool call_entry = true);

// Maps the same file through NtCreateSection(SEC_IMAGE) + NtMapViewOfSection instead of
// VirtualAllocEx, so the target sees MEM_IMAGE backed by the DLL on disk rather than
// private executable memory. Relocations and imports are applied by hand exactly like the
// manual map. This is the mapping the protected path uses.
ManualMapResult ImageMapDll(HANDLE hProc, DWORD pid, const std::vector<uint8_t>& file,
                            const std::wstring& dllPath);