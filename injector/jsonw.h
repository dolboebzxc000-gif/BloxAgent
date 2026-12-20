// Tiny JSON writer for the injector / pipe probe: exactly one compact line,
// UTF-8, no third-party dependencies.
#pragma once

#include <cstdint>
#include <string>

class JsonLine {
 public:
  JsonLine& Raw(const char* s);
  JsonLine& Raw(const std::string& s);
  JsonLine& Key(const char* k);
  JsonLine& Str(const std::string& v);
  JsonLine& Num(long long v);
  JsonLine& UNum(unsigned long long v);
  JsonLine& Bool(bool v);
  JsonLine& Null();
  JsonLine& Hex(uint64_t v);
  JsonLine& OpenObject();
  JsonLine& CloseObject();
  JsonLine& OpenArray();
  JsonLine& CloseArray();
  const std::string& Text() const { return buf_; }

 private:
  void Sep();

  std::string buf_;
  bool needComma_ = false;
};

std::string JsonQuote(const std::string& s);
std::string JsonHexValue(uint64_t v);
std::string Narrow(const std::wstring& w);
std::wstring Widen(const std::string& s);
