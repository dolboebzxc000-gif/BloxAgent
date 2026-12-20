// pipeprobe - minimal CLI client for the BloxAgent named pipe.
//
// Used for manual testing and by the report: it prints the raw response frame.
//   pipeprobe --pid 1234 --cmd ping
//   pipeprobe --pid 1234 --cmd exec --script "print(1+1)"
//   pipeprobe --pid 1234 --cmd exec --script @C:\path\to\script.lua
//   pipeprobe --pid 1234 --cmd console --limit 50
#include <windows.h>
#include <shellapi.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "jsonw.h"
#include "pipecli.h"

namespace {

bool ReadScriptFile(const std::wstring& path, std::string& out) {
  HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER sz;
  sz.QuadPart = 0;
  if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > (8ll * 1024 * 1024)) {
    CloseHandle(h);
    return false;
  }
  out.assign(static_cast<size_t>(sz.QuadPart), 0);
  DWORD got = 0;
  BOOL ok = out.empty() ? TRUE : ReadFile(h, &out[0], static_cast<DWORD>(out.size()), &got, nullptr);
  CloseHandle(h);
  return ok && got == out.size();
}

void Usage() {
  std::fprintf(stderr,
               "usage: pipeprobe --pid <n> [--cmd ping|state|exec|console|clear|diagnose|shutdown]\n"
               "                 [--script <lua|@file>] [--timeout <ms>] [--limit <n>] [--id <n>]\n");
}

}  // namespace

int main() {
  int wargc = 0;
  LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
  std::vector<std::wstring> args;
  if (wargv) {
    for (int i = 1; i < wargc; i++) args.emplace_back(wargv[i]);
    LocalFree(wargv);
  }
  DWORD pid = 0;
  std::string cmd = "ping";
  std::wstring script;
  long long timeout = 15000;
  long long limit = 200;
  long long id = 1;
  for (size_t i = 0; i < args.size(); i++) {
    const std::wstring& a = args[i];
    auto need = [&](const char* what) -> const wchar_t* {
      if (i + 1 >= args.size()) {
        std::fprintf(stderr, "%s needs a value\n", what);
        return nullptr;
      }
      return args[++i].c_str();
    };
    if (a == L"--pid") {
      const wchar_t* v = need("--pid");
      if (!v) return 2;
      pid = static_cast<DWORD>(std::wcstoul(v, nullptr, 10));
    } else if (a == L"--cmd") {
      const wchar_t* v = need("--cmd");
      if (!v) return 2;
      cmd = Narrow(v);
    } else if (a == L"--script") {
      const wchar_t* v = need("--script");
      if (!v) return 2;
      script = v;
    } else if (a == L"--timeout") {
      const wchar_t* v = need("--timeout");
      if (!v) return 2;
      timeout = std::wcstoll(v, nullptr, 10);
    } else if (a == L"--limit") {
      const wchar_t* v = need("--limit");
      if (!v) return 2;
      limit = std::wcstoll(v, nullptr, 10);
    } else if (a == L"--id") {
      const wchar_t* v = need("--id");
      if (!v) return 2;
      id = std::wcstoll(v, nullptr, 10);
    } else if (a == L"-h" || a == L"--help") {
      Usage();
      return 0;
    } else {
      std::fprintf(stderr, "unknown argument: %s\n", Narrow(a).c_str());
      Usage();
      return 2;
    }
  }
  if (pid == 0) {
    Usage();
    return 2;
  }
  std::string scriptUtf8 = Narrow(script);
  if (!script.empty() && script[0] == 64) {
    std::string fromFile;
    if (!ReadScriptFile(script.substr(1), fromFile)) {
      std::fprintf(stderr, "cannot read script file: %s\n", Narrow(script.substr(1)).c_str());
      return 1;
    }
    scriptUtf8 = fromFile;
  }
  JsonLine j;
  j.OpenObject().Key("id").Num(id).Key("cmd").Str(cmd);
  if (cmd == "exec") {
    j.Key("script").Str(scriptUtf8).Key("timeout_ms").Num(timeout);
  } else if (cmd == "console") {
    j.Key("limit").Num(limit);
  }
  j.CloseObject();
  std::string response;
  std::string err;
  if (!PipeRequest(pid, j.Text(), response, err)) {
    std::fprintf(stderr, "pipe error: %s\n", err.c_str());
    std::printf("{\"ok\":false,\"error\":\"not_found: pipe\"}\n");
    return 1;
  }
  std::printf("%s\n", response.c_str());
  return 0;
}
