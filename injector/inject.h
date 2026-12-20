#pragma once

#include <windows.h>

#include <cstdint>
#include <string>

struct InjectResult {
  bool ok = false;
  std::string stage;
  std::string error;
  uint64_t base = 0;
  std::string note;
};

// method: manual | crt | apc | hijack
InjectResult InjectDll(DWORD pid, const std::wstring& dllPath, const std::string& method,
                       const std::string& entryExport = "", bool freeAfter = false, bool rwAfter = false);