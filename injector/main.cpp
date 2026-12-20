// blox-inject - CLI injector for bloxagent.dll.
//
// Exactly one JSON line goes to stdout, everything else goes to stderr.
// Exit code: 0 on success, 1 on any error.
//
// Arguments are read through GetCommandLineW/CommandLineToArgvW because the
// workspace path contains non-ANSI characters and main() would mangle them.
#include <windows.h>
#include <shellapi.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "inject.h"
#include "jsonw.h"
#include "payloadsig.h"
#include "pipecli.h"
#include "proc.h"
#include "selfsig.h"

namespace {

struct Options {
  std::wstring command;
  std::wstring process;
  std::wstring dll;
  std::wstring sigPath;     // --sig: подпись берётся отсюда, а не из <dll>.sig
  std::string method = "manual";
  std::string entryExport;  // --export: какой экспорт DLL звать на перехваченном потоке
  bool freeAfter = false;   // --free: снять образ сразу после возврата пробного экспорта
  bool rwAfter = false;     // --rw: снять право execute со всех секций (диагностика)
  bool requireSig = false;  // --require-sig: отказать, если у DLL нет .sig
  DWORD pid = 0;
  bool hasPid = false;
  bool json = false;
};

void PrintJson(const std::string& line) {
  std::fwrite(line.data(), 1, line.size(), stdout);
  std::fputc(10, stdout);
  std::fflush(stdout);
}

int Fail(const std::string& code, const std::string& text, const char* stage = nullptr, DWORD pid = 0) {
  JsonLine j;
  j.OpenObject().Key("ok").Bool(false).Key("error").Str(code + ": " + text);
  if (stage) j.Key("stage").Str(stage);
  if (pid) j.Key("pid").UNum(pid);
  j.CloseObject();
  PrintJson(j.Text());
  return 1;
}

std::string PipeNameFor(DWORD pid) {
  return "\\\\.\\pipe\\BloxAgent." + std::to_string(pid);
}

std::wstring ExeDir() {
  wchar_t buf[1024];
  DWORD n = GetModuleFileNameW(nullptr, buf, 1024);
  std::wstring dir(buf, n);
  size_t p = dir.find_last_of(L"\\/");
  if (p != std::wstring::npos) dir = dir.substr(0, p);
  return dir;
}

bool ParseArgs(const std::vector<std::wstring>& args, Options& o, std::string& err) {
  for (size_t i = 0; i < args.size(); i++) {
    const std::wstring& a = args[i];
    if (a == L"--json") {
      o.json = true;
      continue;
    }
    if (a == L"--free") {
      o.freeAfter = true;
      continue;
    }
    if (a == L"--image") {
      o.method = "image-inline";
      continue;
    }
    if (a == L"--rw") {
      o.rwAfter = true;
      continue;
    }
    if (a == L"--require-sig") {
      o.requireSig = true;
      continue;
    }
    if (a == L"--pid" || a == L"--process" || a == L"--dll" || a == L"--sig" ||
        a == L"--method" || a == L"--export") {
      if (i + 1 >= args.size()) {
        err = Narrow(a) + " needs a value";
        return false;
      }
      const std::wstring& v = args[++i];
      if (a == L"--pid") {
        wchar_t* end = nullptr;
        unsigned long n = std::wcstoul(v.c_str(), &end, 10);
        if (end == v.c_str() || (end && *end != 0) || n == 0) {
          err = "bad --pid value: " + Narrow(v);
          return false;
        }
        o.pid = static_cast<DWORD>(n);
        o.hasPid = true;
      } else if (a == L"--process") {
        o.process = v;
      } else if (a == L"--dll") {
        o.dll = v;
      } else if (a == L"--sig") {
        o.sigPath = v;
      } else if (a == L"--export") {
        o.entryExport = Narrow(v);
      } else {
        o.method = Narrow(v);
      }
      continue;
    }
    if (!a.empty() && a[0] == 45) {
      err = "unknown flag: " + Narrow(a);
      return false;
    }
    if (!o.command.empty()) {
      err = "unexpected argument: " + Narrow(a);
      return false;
    }
    o.command = a;
  }
  return true;
}

bool ResolvePid(const Options& o, DWORD& pid, std::string& err) {
  if (o.hasPid) {
    pid = o.pid;
    return true;
  }
  if (o.process.empty()) {
    err = "--pid or --process is required";
    return false;
  }
  FoundProcess fp = FindProcessByName(Narrow(o.process));
  if (!fp.found) {
    err = Narrow(o.process);
    return false;
  }
  pid = fp.main_pid;
  return true;
}

int CmdFind(const Options& o) {
  if (o.process.empty()) return Fail("bad_request", "find requires --process <name>");
  FoundProcess fp = FindProcessByName(Narrow(o.process));
  JsonLine j;
  j.OpenObject();
  if (!fp.found) {
    j.Key("ok").Bool(false).Key("error").Str("process_not_found: " + Narrow(o.process));
    j.Key("pids").OpenArray().CloseArray();
    j.CloseObject();
    PrintJson(j.Text());
    return 1;
  }
  j.Key("ok").Bool(true).Key("process").Str(fp.name);
  j.Key("pids").OpenArray();
  for (size_t i = 0; i < fp.pids.size(); i++) j.UNum(fp.pids[i]);
  j.CloseArray().Key("main_pid").UNum(fp.main_pid).Key("path").Str(fp.path).CloseObject();
  PrintJson(j.Text());
  return 0;
}

int CmdList() {
  std::vector<ProcEntry> procs = ListProcesses();
  JsonLine j;
  j.OpenObject().Key("ok").Bool(true).Key("processes").OpenArray();
  for (const ProcEntry& p : procs) {
    j.OpenObject().Key("name").Str(p.name).Key("pid").UNum(p.pid).Key("path").Str(p.path).CloseObject();
  }
  j.CloseArray().CloseObject();
  PrintJson(j.Text());
  return 0;
}

// Verifies a payload sidecar without touching any process. Used by build.ps1 to decide
// whether the existing .sig can be kept (signing is randomized, so re-signing identical
// bytes churns hashes) and to check the signature pack.exe embedded into the loader.
int CmdVerify(const Options& o) {
  const std::wstring dll = o.dll.empty() ? ExeDir() + L"\\bloxagent.dll" : o.dll;
  if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
    return Fail("not_found", "DLL not found: " + Narrow(dll), "verify");
  }
  std::string sig_err;
  std::string text_sha256;
  if (!ba::VerifyPayloadSignature(dll, sig_err, &text_sha256, o.sigPath)) {
    std::fprintf(stderr, "verify: signature: %s\n", sig_err.c_str());
    JsonLine j;
    j.OpenObject().Key("ok").Bool(false);
    j.Key("error").Str("signature: " + sig_err);
    j.Key("stage").Str("verify").Key("dll").Str(Narrow(dll));
    if (!o.sigPath.empty()) j.Key("sig").Str(Narrow(o.sigPath));
    j.CloseObject();
    PrintJson(j.Text());
    return 1;
  }
  JsonLine j;
  j.OpenObject().Key("ok").Bool(true).Key("dll").Str(Narrow(dll));
  if (!o.sigPath.empty()) j.Key("sig").Str(Narrow(o.sigPath));
  j.Key("text_sha256").Str(text_sha256).CloseObject();
  PrintJson(j.Text());
  return 0;
}

int CmdAttach(const Options& o) {
  DWORD pid = 0;
  std::string err;
  if (!o.hasPid && o.process.empty()) return Fail("bad_request", "--pid or --process is required");
  if (!ResolvePid(o, pid, err)) {
    return Fail("not_found", "process_not_found: " + err, "open_process", 0);
  }
  std::wstring dll = o.dll.empty() ? ExeDir() + L"\\bloxagent.dll" : o.dll;
  if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
    std::fprintf(stderr, "attach: DLL missing: %s\n", Narrow(dll).c_str());
    return Fail("not_found", "DLL not found: " + Narrow(dll), "map", pid);
  }
  // The payload must be signed, always. bloxagent.dll.sig holds a raw ECDSA P-256
  // signature (r||s) over sha256(.text); the public key is pinned in
  // payloadsig.cpp, so a swapped DLL cannot bring a matching key along. There is
  // no bypass flag on purpose: a build that has to be signed is signed by
  // build.ps1, and a dev DLL gets its sidecar from injector/sign_payload.ps1.
  // --require-sig is still accepted (the loader and older scripts pass it) but it
  // no longer changes anything: the check is unconditional.
  if (o.requireSig) std::fprintf(stderr, "attach: --require-sig is the default now\n");
  std::string sig_err;
  std::string text_sha256;
  if (!ba::VerifyPayloadSignature(dll, sig_err, &text_sha256, o.sigPath)) {
    std::fprintf(stderr, "attach: signature: %s\n", sig_err.c_str());
    JsonLine j;
    j.OpenObject().Key("ok").Bool(false);
    j.Key("error").Str("signature: " + sig_err);
    j.Key("stage").Str("verify").Key("pid").UNum(pid);
    j.Key("dll").Str(Narrow(dll));
    j.CloseObject();
    PrintJson(j.Text());
    return 1;
  }
  std::fprintf(stderr, "attach: payload signature ok (sha256.text=%s)\n", text_sha256.c_str());

  uint64_t t0 = GetTickCount64();
  InjectResult r = InjectDll(pid, dll, o.method, o.entryExport, o.freeAfter, o.rwAfter);
  uint64_t elapsed = GetTickCount64() - t0;
  if (!r.ok) {
    std::fprintf(stderr, "attach: %s: %s\n", r.stage.c_str(), r.error.c_str());
    std::string code = r.stage.empty() ? "internal" : r.stage;
    return Fail(code, r.error, code.c_str(), pid);
  }
  JsonLine j;
  j.OpenObject().Key("ok").Bool(true);
  j.Key("pid").UNum(pid);
  j.Key("method").Str(o.method);
  j.Key("dll").Str(Narrow(dll));
  j.Key("base").Hex(r.base);
  j.Key("pipe").Str(PipeNameFor(pid));
  j.Key("elapsed_ms").UNum(elapsed);
  j.Key("text_sha256").Str(text_sha256);
  if (!r.note.empty()) j.Key("note").Str(r.note);
  j.CloseObject();
  PrintJson(j.Text());
  return 0;
}

int CmdDetach(const Options& o) {
  DWORD pid = 0;
  std::string err;
  if (!o.hasPid && o.process.empty()) return Fail("bad_request", "--pid or --process is required");
  if (!ResolvePid(o, pid, err)) {
    return Fail("not_found", "process_not_found: " + err);
  }
  std::string resp;
  std::string perr;
  if (!PipeRequest(pid, "{\"id\":1,\"cmd\":\"shutdown\"}", resp, perr)) {
    std::fprintf(stderr, "detach: %s\n", perr.c_str());
    return Fail("not_found", "pipe");
  }
  std::fprintf(stderr, "detach: %s\n", resp.c_str());
  JsonLine j;
  j.OpenObject().Key("ok").Bool(true);
  j.Key("pid").UNum(pid);
  j.Key("note").Str("agent asked to shut down");
  j.CloseObject();
  PrintJson(j.Text());
  return 0;
}

void Usage() {
  std::fprintf(stderr,
               "usage:\n"
               "  blox-inject find   --process <name> [--json]\n"
               "  blox-inject list   [--json]\n"
               "  blox-inject attach (--pid <n> | --process <name>) [--dll <path>] [--method manual|crt|apc|hijack|map-hijack|map-inline|map-inline-thread|image-inline|diag-hijack|diag-write|diag-call|diag-stub] [--export <name>] [--free] [--rw] [--json]\n"
               "  blox-inject detach (--pid <n> | --process <name>) [--json]\n"
               "  blox-inject verify [--dll <path>] [--sig <path>] [--json]   signature of the payload, no process involved\n");
}

}  // namespace

int main(int argc, char** argv) {
  (void)argc;
  (void)argv;
  Options o;
  std::string err;
  int wargc = 0;
  LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
  std::vector<std::wstring> args;
  if (wargv) {
    for (int i = 1; i < wargc; i++) args.emplace_back(wargv[i]);
    LocalFree(wargv);
  }
  // Self-signature first: a binary whose .text no longer matches the stamped signature
  // is not this program any more, whatever its command line says. An unsigned dev build
  // still runs (build.ps1 signs release builds; a plain cmake build has zeroes there).
  const ba::SelfSigStatus self = ba::CheckSelfSignature();
  if (self.state == ba::SelfSigState::kBad) {
    std::fprintf(stderr, "blox-inject: self-signature: %s\n", self.detail.c_str());
    JsonLine j;
    j.OpenObject().Key("ok").Bool(false);
    j.Key("error").Str("self_signature: " + self.detail);
    j.Key("stage").Str("selfsig");
    j.CloseObject();
    PrintJson(j.Text());
    return 1;
  }
  if (self.state == ba::SelfSigState::kUnsigned) {
    std::fprintf(stderr, "blox-inject: self-signature: unsigned development build\n");
  }
  if (!ParseArgs(args, o, err)) {
    Usage();
    return Fail("bad_request", err);
  }
  if (o.command.empty()) {
    Usage();
    return Fail("bad_request", "missing command (find|list|attach|detach)");
  }
  if (o.command == L"find") return CmdFind(o);
  if (o.command == L"list") return CmdList();
  if (o.command == L"attach") return CmdAttach(o);
  if (o.command == L"detach") return CmdDetach(o);
  if (o.command == L"verify") return CmdVerify(o);
  Usage();
  return Fail("bad_request", "unknown command: " + Narrow(o.command));
}