// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0

#include "encoding.h"

namespace shipside {
namespace internal {

namespace {

constexpr char kHexDigits[] = "0123456789abcdef";
constexpr char kBase64Alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int HexValue(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  return -1;
}

int Base64Value(uint8_t c) {
  if (c >= 'A' && c <= 'Z')
    return c - 'A';
  if (c >= 'a' && c <= 'z')
    return c - 'a' + 26;
  if (c >= '0' && c <= '9')
    return c - '0' + 52;
  if (c == '+')
    return 62;
  if (c == '/')
    return 63;
  return -1;
}

bool Digits(const std::string& s, size_t pos, size_t n, unsigned* out) {
  unsigned v = 0;
  for (size_t i = pos; i < pos + n; ++i) {
    if (s[i] < '0' || s[i] > '9')
      return false;
    v = v * 10 + static_cast<unsigned>(s[i] - '0');
  }
  *out = v;
  return true;
}

bool IsLeapYear(unsigned y) {
  return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

// Days since 1970-01-01 of a proleptic Gregorian date (y >= 1970).
uint64_t DaysFromCivil(unsigned y, unsigned m, unsigned d) {
  static const unsigned kCumulative[12] = {0,   31,  59,  90,  120, 151,
                                           181, 212, 243, 273, 304, 334};
  uint64_t days = 0;
  for (unsigned year = 1970; year < y; ++year)
    days += IsLeapYear(year) ? 366 : 365;
  days += kCumulative[m - 1];
  if (m > 2 && IsLeapYear(y))
    days += 1;
  return days + d - 1;
}

}  // namespace

std::string HexEncode(const uint8_t* data, size_t size) {
  std::string out;
  out.reserve(size * 2);
  for (size_t i = 0; i < size; ++i) {
    out.push_back(kHexDigits[data[i] >> 4]);
    out.push_back(kHexDigits[data[i] & 0x0F]);
  }
  return out;
}

bool HexDecode(const std::string& hex, std::vector<uint8_t>* out) {
  if (hex.size() % 2 != 0)
    return false;
  out->clear();
  out->reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    int hi = HexValue(hex[i]);
    int lo = HexValue(hex[i + 1]);
    if (hi < 0 || lo < 0)
      return false;
    out->push_back(static_cast<uint8_t>(hi << 4 | lo));
  }
  return true;
}

bool HexDecodeFixed(const std::string& hex, uint8_t* out, size_t size) {
  if (hex.size() != size * 2)
    return false;
  for (size_t i = 0; i < size; ++i) {
    int hi = HexValue(hex[2 * i]);
    int lo = HexValue(hex[2 * i + 1]);
    if (hi < 0 || lo < 0)
      return false;
    out[i] = static_cast<uint8_t>(hi << 4 | lo);
  }
  return true;
}

bool IsHexOfSize(const std::string& s, size_t bytes) {
  if (s.size() != bytes * 2)
    return false;
  for (char c : s) {
    if (HexValue(c) < 0)
      return false;
  }
  return true;
}

void Base64Encode(const uint8_t* data, size_t size, std::string* out) {
  out->clear();
  out->reserve((size + 2) / 3 * 4);
  size_t i = 0;
  for (; i + 3 <= size; i += 3) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16 |
                 static_cast<uint32_t>(data[i + 1]) << 8 | data[i + 2];
    out->push_back(kBase64Alphabet[v >> 18]);
    out->push_back(kBase64Alphabet[(v >> 12) & 63]);
    out->push_back(kBase64Alphabet[(v >> 6) & 63]);
    out->push_back(kBase64Alphabet[v & 63]);
  }
  size_t rest = size - i;
  if (rest == 1) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    out->push_back(kBase64Alphabet[v >> 18]);
    out->push_back(kBase64Alphabet[(v >> 12) & 63]);
    out->append("==");
  } else if (rest == 2) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16 |
                 static_cast<uint32_t>(data[i + 1]) << 8;
    out->push_back(kBase64Alphabet[v >> 18]);
    out->push_back(kBase64Alphabet[(v >> 12) & 63]);
    out->push_back(kBase64Alphabet[(v >> 6) & 63]);
    out->push_back('=');
  }
}

bool Base64Decode(const uint8_t* data, size_t size, std::vector<uint8_t>* out) {
  out->clear();
  if (size % 4 != 0)
    return false;
  out->reserve(size / 4 * 3);
  for (size_t i = 0; i < size; i += 4) {
    bool last = i + 4 == size;
    int v[4];
    int pad = 0;
    for (int j = 0; j < 4; ++j) {
      uint8_t c = data[i + static_cast<size_t>(j)];
      if (c == '=' && last && j >= 2) {
        v[j] = 0;
        ++pad;
        continue;
      }
      if (pad)  // a data character after '='
        return false;
      v[j] = Base64Value(c);
      if (v[j] < 0)
        return false;
    }
    uint32_t w = static_cast<uint32_t>(v[0]) << 18 |
                 static_cast<uint32_t>(v[1]) << 12 |
                 static_cast<uint32_t>(v[2]) << 6 | static_cast<uint32_t>(v[3]);
    out->push_back(static_cast<uint8_t>(w >> 16));
    if (pad < 2)
      out->push_back(static_cast<uint8_t>(w >> 8));
    if (pad < 1)
      out->push_back(static_cast<uint8_t>(w));
  }
  // The re-encode rule (FORMAT.md §2) also rejects non-zero trailing bits.
  std::string again;
  Base64Encode(out->data(), out->size(), &again);
  if (again.size() != size ||
      (size && again.compare(0, size, reinterpret_cast<const char*>(data),
                             size) != 0)) {
    out->clear();
    return false;
  }
  return true;
}

bool Base64Decode(const std::string& s, std::vector<uint8_t>* out) {
  return Base64Decode(reinterpret_cast<const uint8_t*>(s.data()), s.size(),
                      out);
}

bool ParseTimestamp(const std::string& s, uint64_t* unix_seconds) {
  if (s.size() != 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' ||
      s[13] != ':' || s[16] != ':' || s[19] != 'Z') {
    return false;
  }
  unsigned y, mo, d, h, mi, se;
  if (!Digits(s, 0, 4, &y) || !Digits(s, 5, 2, &mo) || !Digits(s, 8, 2, &d) ||
      !Digits(s, 11, 2, &h) || !Digits(s, 14, 2, &mi) ||
      !Digits(s, 17, 2, &se)) {
    return false;
  }
  static const unsigned kDaysInMonth[12] = {31, 28, 31, 30, 31, 30,
                                            31, 31, 30, 31, 30, 31};
  if (y < 1970 || y > 9999 || mo < 1 || mo > 12 || h > 23 || mi > 59 ||
      se > 59) {
    return false;
  }
  unsigned dim = kDaysInMonth[mo - 1] + ((mo == 2 && IsLeapYear(y)) ? 1 : 0);
  if (d < 1 || d > dim)
    return false;
  *unix_seconds =
      DaysFromCivil(y, mo, d) * 86400 + uint64_t{h} * 3600 + mi * 60u + se;
  return true;
}

bool IsId(const std::string& s) {
  if (s.empty() || s.size() > 64)
    return false;
  for (size_t i = 0; i < s.size(); ++i) {
    char c = s[i];
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              (i > 0 && c == '-');
    if (!ok)
      return false;
  }
  return true;
}

}  // namespace internal
}  // namespace shipside
