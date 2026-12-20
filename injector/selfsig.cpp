// Self-signature of blox-inject.exe.
//
// The binary carries its own sha256(.text) signature in .slcsig and the matching public
// key in .slcpub, both stamped after linking by build.ps1 (bloxagent-loader/sign.ps1).
// Same scheme as the loader, so one key and one script sign everything in the release.
// The pin below is what stops a swapped .slcpub from being accepted: an edited .text
// needs a fresh signature from that key.
#include "selfsig.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>

#pragma comment(lib, "bcrypt.lib")

#pragma section(".slcsig", read)
#pragma section(".slcpub", read)

extern "C" {
// volatile: без него компилятор вправе свернуть нулевой инициализатор и выбросить
// проверку целиком.
__declspec(allocate(".slcsig")) volatile const unsigned char kSelfSig[64] = {0};
__declspec(allocate(".slcpub")) volatile const unsigned char kSelfPub[64] = {0};
}  // extern "C"

namespace ba {
namespace {

// sha256 of the release public key (release_pub.bin), the same pin as in the loader.
const unsigned char kPinnedPubHash[32] = {
    0xC3, 0xE1, 0x6A, 0xF1, 0x73, 0x41, 0x4F, 0x11, 0x83, 0x8C, 0x7B, 0xD0, 0xE4, 0x06, 0xFD, 0x9E,
    0x74, 0x0B, 0x1F, 0x47, 0x8E, 0xE5, 0xDD, 0xFB, 0x62, 0xF8, 0xD4, 0xE1, 0x04, 0xC4, 0xA9, 0x4C};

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

bool VerifyEcdsa(const unsigned char hash[32], const unsigned char pub[64],
                 const unsigned char sig[64]) {
  BCRYPT_ALG_HANDLE alg = nullptr;
  if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) < 0) return false;
  struct {
    BCRYPT_ECCKEY_BLOB hdr;
    unsigned char x[32];
    unsigned char y[32];
  } blob{};
  blob.hdr.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
  blob.hdr.cbKey = 32;
  std::memcpy(blob.x, pub, 32);
  std::memcpy(blob.y, pub + 32, 32);
  BCRYPT_KEY_HANDLE key = nullptr;
  bool ok = false;
  if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, (PUCHAR)&blob, sizeof blob, 0) >= 0) {
    ok = BCryptVerifySignature(key, nullptr, (PUCHAR)hash, 32, (PUCHAR)sig, 64, 0) >= 0;
    BCryptDestroyKey(key);
  }
  BCryptCloseAlgorithmProvider(alg, 0);
  return ok;
}

bool AnyNonZero(const unsigned char* p, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (p[i]) return true;
  }
  return false;
}

}  // namespace

SelfSigStatus CheckSelfSignature() {
  SelfSigStatus st;
  HMODULE mod = nullptr;
  if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                          reinterpret_cast<LPCWSTR>(&CheckSelfSignature), &mod) ||
      !mod) {
    st.state = SelfSigState::kBad;
    st.detail = "cannot locate own image";
    return st;
  }
  const auto* base = reinterpret_cast<const unsigned char*>(mod);
  const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
  if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
    st.state = SelfSigState::kBad;
    st.detail = "own image has no MZ header";
    return st;
  }
  const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
    st.state = SelfSigState::kBad;
    st.detail = "own image has no x64 NT header";
    return st;
  }
  const unsigned char* text = nullptr;
  uint32_t textSize = 0;
  const unsigned char* sig = nullptr;
  const unsigned char* pub = nullptr;
  const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
  for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
    const char* name = reinterpret_cast<const char*>(sec[i].Name);
    if (!std::strncmp(name, ".text", 5)) {
      text = base + sec[i].VirtualAddress;
      textSize = sec[i].SizeOfRawData;
    } else if (!std::strncmp(name, ".slcsig", 7)) {
      sig = base + sec[i].VirtualAddress;
    } else if (!std::strncmp(name, ".slcpub", 7)) {
      pub = base + sec[i].VirtualAddress;
    }
  }
  // The arrays are the reference that keeps both sections in the image: the linker drops
  // unreferenced data, and parsing the headers alone would not count as a use. They are
  // also the fallback when the section table cannot be read for some reason.
  if (!sig) sig = const_cast<const unsigned char*>(&kSelfSig[0]);
  if (!pub) pub = const_cast<const unsigned char*>(&kSelfPub[0]);
  if (!text || textSize == 0) {
    st.state = SelfSigState::kBad;
    st.detail = "self-signature sections are missing";
    return st;
  }
  const bool haveSig = AnyNonZero(sig, 64);
  const bool havePub = AnyNonZero(pub, 64);
  if (!haveSig && !havePub) {
    st.state = SelfSigState::kUnsigned;
    st.detail = "unsigned";
    return st;
  }
  if (!haveSig || !havePub) {
    st.state = SelfSigState::kBad;
    st.detail = "half-stamped binary (only one of .slcsig/.slcpub is filled)";
    return st;
  }
  unsigned char pubHash[32]{};
  if (!Sha256(pub, 64, pubHash) || std::memcmp(pubHash, kPinnedPubHash, 32) != 0) {
    st.state = SelfSigState::kBad;
    st.detail = "embedded public key is not the release key";
    return st;
  }
  unsigned char digest[32]{};
  if (!Sha256(text, textSize, digest)) {
    st.state = SelfSigState::kBad;
    st.detail = "hashing own .text failed";
    return st;
  }
  if (!VerifyEcdsa(digest, pub, sig)) {
    st.state = SelfSigState::kBad;
    st.detail = "signature does not match .text";
    return st;
  }
  st.state = SelfSigState::kOk;
  st.detail = "ok";
  return st;
}

}  // namespace ba
