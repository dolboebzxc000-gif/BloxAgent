#pragma once

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

struct ProcEntry {
  DWORD pid = 0;
  std::string name;
  std::string path;
  bool has_window = false;
};

std::vector<ProcEntry> ListProcesses();
bool ProcessHasWindow(DWORD pid);
bool ProcessAlive(DWORD pid);

struct FoundProcess {
  bool found = false;
  std::vector<DWORD> pids;
  DWORD main_pid = 0;
  std::string path;
  std::string name;
};

// Accepts "foo.exe" or "foo"; matching is case-insensitive on the image name.
FoundProcess FindProcessByName(const std::string& name);

struct TargetModule {
  bool found = false;
  uint64_t base = 0;
  uint64_t size = 0;
  std::string name;
  std::string path;
};

TargetModule FindModuleInProcess(DWORD pid, const std::string& dllName);

std::string ImageNameFromPath(const std::string& path);
std::string ProcessImageName(DWORD pid);
std::string ToLowerAscii(const std::string& s);