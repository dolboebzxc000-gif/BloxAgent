#include "pipecli.h"

#include <cstdio>

namespace {

bool WriteAll(HANDLE h, const char* buf, DWORD len) {
  DWORD off = 0;
  while (off < len) {
    DWORD w = 0;
    if (!WriteFile(h, buf + off, len - off, &w, nullptr)) return false;
    if (w == 0) return false;
    off += w;
  }
  return true;
}

bool ReadAll(HANDLE h, char* buf, DWORD len) {
  DWORD off = 0;
  while (off < len) {
    DWORD r = 0;
    if (!ReadFile(h, buf + off, len - off, &r, nullptr)) return false;
    if (r == 0) return false;
    off += r;
  }
  return true;
}

}  // namespace

bool PipeRequest(DWORD pid, const std::string& request, std::string& response, std::string& err) {
  char name[128];
  std::snprintf(name, sizeof(name), "\\\\.\\pipe\\BloxAgent.%lu", static_cast<unsigned long>(pid));
  HANDLE h = INVALID_HANDLE_VALUE;
  DWORD start = GetTickCount();
  for (;;) {
    h = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) break;
    DWORD e = GetLastError();
    if (e != ERROR_PIPE_BUSY && e != ERROR_FILE_NOT_FOUND) {
      err = "CreateFile on the pipe failed, GetLastError=" + std::to_string(e);
      return false;
    }
    if (GetTickCount() - start >= 5000) {
      err = "pipe is not available";
      return false;
    }
    if (e == ERROR_PIPE_BUSY) WaitNamedPipeA(name, 200);
    else Sleep(50);
  }
  DWORD mode = PIPE_READMODE_BYTE;
  SetNamedPipeHandleState(h, &mode, nullptr, nullptr);
  char hdr[4];
  DWORD len = static_cast<DWORD>(request.size());
  hdr[0] = static_cast<char>(len & 0xFF);
  hdr[1] = static_cast<char>((len >> 8) & 0xFF);
  hdr[2] = static_cast<char>((len >> 16) & 0xFF);
  hdr[3] = static_cast<char>((len >> 24) & 0xFF);
  bool ok = WriteAll(h, hdr, 4) && WriteAll(h, request.data(), len);
  if (!ok) {
    err = "WriteFile to the pipe failed";
    CloseHandle(h);
    return false;
  }
  char rhdr[4];
  if (!ReadAll(h, rhdr, 4)) {
    err = "ReadFile from the pipe failed";
    CloseHandle(h);
    return false;
  }
  DWORD rlen = static_cast<DWORD>(static_cast<unsigned char>(rhdr[0])) |
               (static_cast<DWORD>(static_cast<unsigned char>(rhdr[1])) << 8) |
               (static_cast<DWORD>(static_cast<unsigned char>(rhdr[2])) << 16) |
               (static_cast<DWORD>(static_cast<unsigned char>(rhdr[3])) << 24);
  if (rlen > 16u * 1024u * 1024u) {
    err = "response frame is larger than 16 MiB";
    CloseHandle(h);
    return false;
  }
  response.assign(rlen, 0);
  if (rlen && !ReadAll(h, &response[0], rlen)) {
    err = "ReadFile failed on the response body";
    CloseHandle(h);
    return false;
  }
  CloseHandle(h);
  return true;
}
