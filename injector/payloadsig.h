#pragma once

#include <string>

namespace ba {

// Verifies that DLL is the release payload: sha256(.text) must match a raw
// ECDSA P-256 signature in `<dll>.sig`, checked against the key pinned below.
// Returns false and fills err on any read, parse or crypto failure.
// text_sha256, when given, receives the lowercase hex digest that was verified, so the
// caller can log exactly which build it accepted.
// sig_path overrides the sidecar location; empty means "<dll>.sig". pack-time signatures
// live inside payload.h rather than on disk, and the loader check wants to test those
// bytes without copying the DLL next to them.
bool VerifyPayloadSignature(const std::wstring& dll_path, std::string& err,
                            std::string* text_sha256 = nullptr,
                            const std::wstring& sig_path = L"");

} // namespace ba