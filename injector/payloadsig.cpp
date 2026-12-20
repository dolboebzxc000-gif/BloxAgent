// Payload authenticity check.
//
// bloxagent.dll ships with a sidecar `<dll>.sig` holding a raw 64-byte ECDSA
// P-256 signature (r||s) over sha256 of the image's .text. The public key is
// pinned here rather than read from disk: swapping the DLL leaves nothing to
// sign with, and patching this check means patching (or rebuilding) a binary
// the operator ships, not editing a text file next to the payload.
#include "payloadsig.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace ba {
namespace {

// X||Y of the release key (release_pub.bin), same pin as the loader.
const unsigned char kPinnedKey[64] = {0x5F,0x11,0x0F,0x95,0xB6,0x85,0xB0,0x0F,0x23,0xD9,0x41,0x7E,0x79,0x55,0xA0,0xE6,0x38,0x60,0xA9,0xE7,0xE2,0xD4,0x3E,0xE0,0x34,0xCF,0xA6,0x73,0xAE,0xFF,0xA1,0xA0,0x6C,0x26,0x69,0xC6,0x77,0xD8,0x56,0xA8,0xB3,0x71,0x9B,0x60,0xC8,0x38,0xC0,0xCE,0xDE,0x47,0x49,0x45,0xF8,0x4B,0xF9,0xA0,0x09,0xD4,0x1E,0xB4,0xE7,0x6B,0x95,0x21};

bool Sha256(const void* data, size_t len, unsigned char out[32]) {
  BCRYPT_ALG_HANDLE alg = nullptr;
  if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
  bool ok = false;
  BCRYPT_HASH_HANDLE h = nullptr;
  if (BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) >= 0) {
    if (len == 0 || BCryptHashData(h, (PUCHAR)data, (ULONG)len, 0) >= 0) {
      ok = BCryptFinishHash(h, out, 32, 0) >= 0;
    }
    BCryptDestroyHash(h);
  }
  BCryptCloseAlgorithmProvider(alg, 0);
  return ok;
}

bool VerifyEcdsa(const unsigned char hash[32], const unsigned char sig[64]) {
  BCRYPT_ALG_HANDLE alg = nullptr;
  if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) < 0) return false;
  struct {
    BCRYPT_ECCKEY_BLOB hdr;
    unsigned char x[32];
    unsigned char y[32];
  } blob{};
  blob.hdr.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
  blob.hdr.cbKey = 32;
  std::memcpy(blob.x, kPinnedKey, 32);
  std::memcpy(blob.y, kPinnedKey + 32, 32);
  BCRYPT_KEY_HANDLE key = nullptr;
  bool ok = false;
  if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, (PUCHAR)&blob, sizeof blob, 0) >= 0) {
    ok = BCryptVerifySignature(key, nullptr, (PUCHAR)hash, 32, (PUCHAR)sig, 64, 0) >= 0;
    BCryptDestroyKey(key);
  }
  BCryptCloseAlgorithmProvider(alg, 0);
  return ok;
}

bool ReadAll(const std::wstring& path, std::vector<unsigned char>& out) {
  HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
  if (f == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER size{};
  if (!GetFileSizeEx(f, &size) || size.QuadPart <= 0 || size.QuadPart > (64 << 20)) {
    CloseHandle(f);
    return false;
  }
  out.resize((size_t)size.QuadPart);
  DWORD got = 0;
  const bool ok = ReadFile(f, out.data(), (DWORD)out.size(), &got, nullptr) != 0 && got == out.size();
  CloseHandle(f);
  return ok;
}

} // namespace

bool VerifyPayloadSignature(const std::wstring& dll_path, std::string& err,
                            std::string* text_sha256, const std::wstring& sig_path) {
  if (text_sha256) text_sha256->clear();
  err.clear();
  std::vector<unsigned char> file;
  if (!ReadAll(dll_path, file)) { err = "payload is not readable"; return false; }

  auto* dos = (IMAGE_DOS_HEADER*)file.data();
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) { err = "payload is not a PE"; return false; }
  if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > file.size()) { err = "payload header is truncated"; return false; }
  auto* nt = (IMAGE_NT_HEADERS*)(file.data() + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE) { err = "payload has no NT header"; return false; }
  if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) { err = "payload is not x64"; return false; }

  const IMAGE_SECTION_HEADER* text = nullptr;
  auto* sec = IMAGE_FIRST_SECTION(nt);
  for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
    if (!std::memcmp(sec[i].Name, ".text", 5)) text = &sec[i];
  }
  if (!text) { err = "payload has no .text"; return false; }
  if ((size_t)text->PointerToRawData + text->SizeOfRawData > file.size()) { err = "payload .text is out of bounds"; return false; }

  unsigned char digest[32]{};
  if (!Sha256(file.data() + text->PointerToRawData, text->SizeOfRawData, digest)) {
    err = "payload hashing failed";
    return false;
  }

  const std::wstring sidecar = sig_path.empty() ? dll_path + L".sig" : sig_path;
  std::vector<unsigned char> sigfile;
  if (!ReadAll(sidecar, sigfile)) { err = "payload signature is missing"; return false; }
  if (sigfile.size() != 64) { err = "payload signature is malformed"; return false; }

  if (text_sha256) {
    static const char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(64);
    for (int i = 0; i < 32; i++) {
      hex.push_back(kHex[digest[i] >> 4]);
      hex.push_back(kHex[digest[i] & 0xF]);
    }
    *text_sha256 = hex;
  }

  const bool ok = VerifyEcdsa(digest, sigfile.data());
  SecureZeroMemory(digest, sizeof digest);
  if (!ok) err = "payload signature is invalid";
  return ok;
}

} // namespace ba