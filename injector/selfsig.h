#pragma once

#include <string>

namespace ba {

// What the binary says about itself in .slcsig/.slcpub (stamped by build.ps1).
enum class SelfSigState {
  kUnsigned,  // both sections are all zeroes: a development build, not a release
  kOk,        // sha256(.text) verifies against the embedded key and the pinned digest
  kBad,       // signature is present but does not verify: the binary was modified
};

struct SelfSigStatus {
  SelfSigState state = SelfSigState::kUnsigned;
  std::string detail;  // "unsigned", "ok", or the reason the check failed
};

// Reads the two sections from this process's own image and verifies the signature over
// the in-memory .text. Never throws; a missing section is "unsigned", not an error.
SelfSigStatus CheckSelfSignature();

}  // namespace ba
