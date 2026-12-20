#include "jsonw.h"

#include <windows.h>

#include <cstdio>

static void EscapeTo(std::string& out, const std::string& s) {
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char esc[8];
          static const char hd[] = "0123456789abcdef";
          esc[0] = '\\'; esc[1] = 'u'; esc[2] = '0'; esc[3] = '0';
          esc[4] = hd[(c >> 4) & 0xF];
          esc[5] = hd[c & 0xF];
          out.append(esc, 6);
        } else {
          out.push_back((char)c);
        }
    }
  }
  out.push_back('"');
}

std::string JsonQuote(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 2);
  EscapeTo(out, s);
  return out;
}

std::string JsonHexValue(uint64_t v) {
  char tmp[32];
  snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)v);
  return std::string(tmp);
}

std::string Narrow(const std::wstring& w) {
  if (w.empty()) return std::string();
  int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
  if (n <= 0) return std::string();
  std::string out((size_t)n, 0);
  WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &out[0], n, nullptr, nullptr);
  return out;
}

std::wstring Widen(const std::string& s) {
  if (s.empty()) return std::wstring();
  int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
  if (n <= 0) return std::wstring();
  std::wstring out((size_t)n, 0);
  MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &out[0], n);
  return out;
}

JsonLine& JsonLine::Raw(const char* s) { buf_ += s; needComma_ = true; return *this; }
JsonLine& JsonLine::Raw(const std::string& s) { buf_ += s; needComma_ = true; return *this; }

void JsonLine::Sep() {
  if (!needComma_) return;
  buf_ += ',';
  needComma_ = false;
}

JsonLine& JsonLine::Key(const char* k) {
  Sep();
  buf_ += '"';
  buf_ += k;
  buf_ += "\":";
  needComma_ = false;
  return *this;
}

JsonLine& JsonLine::Str(const std::string& v) { Sep(); buf_ += JsonQuote(v); needComma_ = true; return *this; }
JsonLine& JsonLine::Num(long long v) { Sep(); buf_ += std::to_string(v); needComma_ = true; return *this; }
JsonLine& JsonLine::UNum(unsigned long long v) { Sep(); buf_ += std::to_string(v); needComma_ = true; return *this; }
JsonLine& JsonLine::Bool(bool v) { Sep(); buf_ += v ? "true" : "false"; needComma_ = true; return *this; }
JsonLine& JsonLine::Null() { Sep(); buf_ += "null"; needComma_ = true; return *this; }
JsonLine& JsonLine::Hex(uint64_t v) { Sep(); buf_ += JsonQuote(JsonHexValue(v)); needComma_ = true; return *this; }
JsonLine& JsonLine::OpenObject() { Sep(); buf_ += '{'; needComma_ = false; return *this; }
JsonLine& JsonLine::CloseObject() { buf_ += '}'; needComma_ = true; return *this; }
JsonLine& JsonLine::OpenArray() { Sep(); buf_ += '['; needComma_ = false; return *this; }
JsonLine& JsonLine::CloseArray() { buf_ += ']'; needComma_ = true; return *this; }
