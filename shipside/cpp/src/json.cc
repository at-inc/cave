// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0

#include "json.h"

#include <string.h>

#include <algorithm>
#include <utility>

namespace shipside {
namespace internal {

namespace {

bool IsWs(uint8_t c) {
  return c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D;
}

// --- Strict validating parser -------------------------------------------

struct RawKey {
  const uint8_t* data;  // after the opening quote
  size_t size;          // raw length, escapes included
};

class Parser {
 public:
  Parser(const uint8_t* data, size_t size) : p_(data), end_(data + size) {}

  bool Document(const uint8_t** root) {
    SkipWs();
    if (p_ == end_ || *p_ != '{')
      return false;
    *root = p_;
    if (!Object(1))
      return false;
    SkipWs();
    return p_ == end_;
  }

 private:
  void SkipWs() {
    while (p_ != end_ && IsWs(*p_))
      ++p_;
  }

  // |depth| is the depth of the enclosing container.
  bool Value(int depth) {
    if (p_ == end_)
      return false;
    switch (*p_) {
      case '{':
        return depth < kMaxJsonDepth && Object(depth + 1);
      case '[':
        return depth < kMaxJsonDepth && Array(depth + 1);
      case '"':
        return String();
      case 't':
        return Literal("true", 4);
      case 'f':
        return Literal("false", 5);
      default:
        return Number();
    }
  }

  bool Literal(const char* text, size_t n) {
    if (static_cast<size_t>(end_ - p_) < n || memcmp(p_, text, n) != 0)
      return false;
    p_ += n;
    return true;
  }

  bool Number() {
    if (*p_ == '0') {
      ++p_;
      return true;
    }
    if (*p_ < '1' || *p_ > '9')
      return false;
    uint64_t value = 0;
    int digits = 0;
    while (p_ != end_ && *p_ >= '0' && *p_ <= '9') {
      if (++digits > 16)
        return false;
      value = value * 10 + static_cast<uint64_t>(*p_ - '0');
      ++p_;
    }
    return value <= kMaxJsonInteger;
  }

  bool String() {
    ++p_;  // opening quote
    while (p_ != end_) {
      uint8_t c = *p_;
      if (c == '"') {
        ++p_;
        return true;
      }
      if (c == '\\') {
        if (end_ - p_ < 2 || (p_[1] != '"' && p_[1] != '\\'))
          return false;
        p_ += 2;
        continue;
      }
      if (c < 0x20 || c > 0x7E)
        return false;
      ++p_;
    }
    return false;
  }

  bool Object(int depth) {
    ++p_;  // '{'
    std::vector<RawKey> keys;
    SkipWs();
    if (p_ != end_ && *p_ == '}') {
      ++p_;
      return true;
    }
    for (;;) {
      SkipWs();
      if (p_ == end_ || *p_ != '"')
        return false;
      const uint8_t* key_start = p_;
      if (!String())
        return false;
      keys.push_back({key_start + 1, static_cast<size_t>(p_ - key_start) - 2});
      SkipWs();
      if (p_ == end_ || *p_ != ':')
        return false;
      ++p_;
      SkipWs();
      if (!Value(depth))
        return false;
      SkipWs();
      if (p_ == end_)
        return false;
      if (*p_ == ',') {
        ++p_;
        continue;
      }
      if (*p_ != '}')
        return false;
      ++p_;
      break;
    }
    // Every decoded string has exactly one raw spelling (only \" and \\ exist
    // and both are mandatory), so raw equality is decoded equality.
    std::sort(keys.begin(), keys.end(), [](const RawKey& a, const RawKey& b) {
      size_t n = std::min(a.size, b.size);
      int c = n ? memcmp(a.data, b.data, n) : 0;
      return c < 0 || (c == 0 && a.size < b.size);
    });
    for (size_t i = 1; i < keys.size(); ++i) {
      if (keys[i].size == keys[i - 1].size &&
          (keys[i].size == 0 ||
           memcmp(keys[i].data, keys[i - 1].data, keys[i].size) == 0)) {
        return false;
      }
    }
    return true;
  }

  bool Array(int depth) {
    ++p_;  // '['
    SkipWs();
    if (p_ != end_ && *p_ == ']') {
      ++p_;
      return true;
    }
    for (;;) {
      SkipWs();
      if (!Value(depth))
        return false;
      SkipWs();
      if (p_ == end_)
        return false;
      if (*p_ == ',') {
        ++p_;
        continue;
      }
      if (*p_ != ']')
        return false;
      ++p_;
      return true;
    }
  }

  const uint8_t* p_;
  const uint8_t* const end_;
};

// --- Accessors over validated input -------------------------------------
// These rely on the input having been accepted by Parser: every container is
// closed before the end of the buffer, so scans never run past it.

const uint8_t* SkipWsV(const uint8_t* p) {
  while (IsWs(*p))
    ++p;
  return p;
}

const uint8_t* SkipString(const uint8_t* p) {
  ++p;
  while (*p != '"')
    p += (*p == '\\') ? 2 : 1;
  return p + 1;
}

const uint8_t* SkipValue(const uint8_t* p) {
  switch (*p) {
    case '"':
      return SkipString(p);
    case 't':
      return p + 4;
    case 'f':
      return p + 5;
    case '{':
    case '[': {
      int depth = 0;
      for (;;) {
        uint8_t c = *p;
        if (c == '"') {
          p = SkipString(p);
          continue;
        }
        if (c == '{' || c == '[') {
          ++depth;
        } else if (c == '}' || c == ']') {
          if (--depth == 0)
            return p + 1;
        }
        ++p;
      }
    }
    default:
      while (*p >= '0' && *p <= '9')
        ++p;
      return p;
  }
}

// Decoded byte at raw position |*p| inside a string; advances |*p|.
uint8_t NextDecoded(const uint8_t** p) {
  uint8_t c = **p;
  if (c == '\\') {
    c = (*p)[1];
    *p += 2;
  } else {
    *p += 1;
  }
  return c;
}

}  // namespace

JsonValue::Type JsonValue::type() const {
  if (!p_)
    return kNone;
  switch (*p_) {
    case '{':
      return kObject;
    case '[':
      return kArray;
    case '"':
      return kString;
    case 't':
      return kTrue;
    case 'f':
      return kFalse;
    default:
      return kNumber;
  }
}

const uint8_t* JsonValue::end() const {
  return p_ ? SkipValue(p_) : nullptr;
}

bool JsonValue::GetUint(uint64_t* out) const {
  if (type() != kNumber)
    return false;
  uint64_t v = 0;
  for (const uint8_t* p = p_; *p >= '0' && *p <= '9'; ++p)
    v = v * 10 + static_cast<uint64_t>(*p - '0');
  *out = v;
  return true;
}

bool JsonValue::GetString(std::string* out) const {
  if (type() != kString)
    return false;
  out->clear();
  const uint8_t* p = p_ + 1;
  while (*p != '"')
    out->push_back(static_cast<char>(NextDecoded(&p)));
  return true;
}

bool JsonValue::GetBool(bool* out) const {
  Type t = type();
  if (t != kTrue && t != kFalse)
    return false;
  *out = t == kTrue;
  return true;
}

bool JsonValue::StringEquals(const char* s) const {
  if (type() != kString)
    return false;
  const uint8_t* p = p_ + 1;
  while (*p != '"') {
    if (*s == '\0' || NextDecoded(&p) != static_cast<uint8_t>(*s))
      return false;
    ++s;
  }
  return *s == '\0';
}

bool JsonValue::StringEquals(const std::string& s) const {
  if (type() != kString)
    return false;
  const uint8_t* p = p_ + 1;
  size_t i = 0;
  while (*p != '"') {
    if (i == s.size() || NextDecoded(&p) != static_cast<uint8_t>(s[i]))
      return false;
    ++i;
  }
  return i == s.size();
}

bool JsonValue::Find(const char* key, JsonValue* out) const {
  if (type() != kObject)
    return false;
  MemberIterator it(*this);
  JsonValue k, v;
  while (it.Next(&k, &v)) {
    if (k.StringEquals(key)) {
      *out = v;
      return true;
    }
  }
  return false;
}

size_t JsonValue::Count() const {
  size_t n = 0;
  JsonValue k, v;
  if (type() == kObject) {
    MemberIterator it(*this);
    while (it.Next(&k, &v))
      ++n;
  } else if (type() == kArray) {
    ArrayIterator it(*this);
    while (it.Next(&v))
      ++n;
  }
  return n;
}

MemberIterator::MemberIterator(JsonValue object) : cur_(object.begin() + 1) {}

bool MemberIterator::Next(JsonValue* key, JsonValue* value) {
  cur_ = SkipWsV(cur_);
  if (*cur_ == '}')
    return false;
  if (*cur_ == ',')
    cur_ = SkipWsV(cur_ + 1);
  *key = JsonValue(cur_);
  cur_ = SkipWsV(SkipString(cur_));  // at ':'
  cur_ = SkipWsV(cur_ + 1);
  *value = JsonValue(cur_);
  cur_ = SkipValue(cur_);
  return true;
}

ArrayIterator::ArrayIterator(JsonValue array) : cur_(array.begin() + 1) {}

bool ArrayIterator::Next(JsonValue* value) {
  cur_ = SkipWsV(cur_);
  if (*cur_ == ']')
    return false;
  if (*cur_ == ',')
    cur_ = SkipWsV(cur_ + 1);
  *value = JsonValue(cur_);
  cur_ = SkipValue(cur_);
  return true;
}

bool ParseJson(const uint8_t* data, size_t size, JsonValue* root) {
  if (!data || size == 0)
    return false;
  Parser parser(data, size);
  const uint8_t* start = nullptr;
  if (!parser.Document(&start))
    return false;
  *root = JsonValue(start);
  return true;
}

int CompareDecodedStrings(JsonValue a, JsonValue b) {
  const uint8_t* p = a.begin() + 1;
  const uint8_t* q = b.begin() + 1;
  for (;;) {
    bool end_a = *p == '"';
    bool end_b = *q == '"';
    if (end_a || end_b)
      return end_a && end_b ? 0 : (end_a ? -1 : 1);
    uint8_t ca = NextDecoded(&p);
    uint8_t cb = NextDecoded(&q);
    if (ca != cb)
      return ca < cb ? -1 : 1;
  }
}

void AppendCanonical(JsonValue value, std::vector<uint8_t>* out) {
  switch (value.type()) {
    case JsonValue::kObject: {
      std::vector<std::pair<JsonValue, JsonValue>> members;
      MemberIterator it(value);
      JsonValue k, v;
      while (it.Next(&k, &v))
        members.emplace_back(k, v);
      std::sort(members.begin(), members.end(),
                [](const std::pair<JsonValue, JsonValue>& a,
                   const std::pair<JsonValue, JsonValue>& b) {
                  return CompareDecodedStrings(a.first, b.first) < 0;
                });
      out->push_back('{');
      for (size_t i = 0; i < members.size(); ++i) {
        if (i)
          out->push_back(',');
        // A raw string is already canonical: its only escapes are the
        // mandatory \" and \\.
        out->insert(out->end(), members[i].first.begin(),
                    members[i].first.end());
        out->push_back(':');
        AppendCanonical(members[i].second, out);
      }
      out->push_back('}');
      return;
    }
    case JsonValue::kArray: {
      out->push_back('[');
      ArrayIterator it(value);
      JsonValue v;
      bool first = true;
      while (it.Next(&v)) {
        if (!first)
          out->push_back(',');
        first = false;
        AppendCanonical(v, out);
      }
      out->push_back(']');
      return;
    }
    case JsonValue::kString:
    case JsonValue::kNumber:
    case JsonValue::kTrue:
    case JsonValue::kFalse:
      // Numbers are validated to have no leading zeros: already shortest.
      out->insert(out->end(), value.begin(), value.end());
      return;
    case JsonValue::kNone:
      return;
  }
}

}  // namespace internal
}  // namespace shipside
