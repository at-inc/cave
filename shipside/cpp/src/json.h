// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Shipside JSON (FORMAT.md §2): a strict validating parser and a canonical
// serializer. Values are views into the validated input buffer (no tree is
// built), so memory stays bounded by the input whatever its shape.

#ifndef SHIPSIDE_SRC_JSON_H_
#define SHIPSIDE_SRC_JSON_H_

#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>

namespace shipside {
namespace internal {

constexpr int kMaxJsonDepth = 32;
constexpr uint64_t kMaxJsonInteger = 9007199254740991ULL;  // 2^53 - 1

// A value inside a buffer accepted by ParseJson. Only valid while that buffer
// lives. A default-constructed value has type kNone.
class JsonValue {
 public:
  enum Type { kNone, kObject, kArray, kString, kNumber, kTrue, kFalse };

  JsonValue() = default;
  explicit JsonValue(const uint8_t* p) : p_(p) {}

  Type type() const;
  bool is_object() const { return type() == kObject; }
  bool is_array() const { return type() == kArray; }
  bool is_string() const { return type() == kString; }
  bool is_number() const { return type() == kNumber; }
  bool is_bool() const { return type() == kTrue || type() == kFalse; }

  // Scalar accessors; return false on a type mismatch.
  bool GetUint(uint64_t* out) const;
  bool GetString(std::string* out) const;
  bool GetBool(bool* out) const;
  // True if this is a string whose decoded bytes equal |s|.
  bool StringEquals(const char* s) const;
  bool StringEquals(const std::string& s) const;

  // Object member lookup; false if not an object or no such member.
  bool Find(const char* key, JsonValue* out) const;
  // Number of members or elements (0 for scalars).
  size_t Count() const;

  // Raw bytes of the value as it appears in the input.
  const uint8_t* begin() const { return p_; }
  const uint8_t* end() const;

 private:
  const uint8_t* p_ = nullptr;
};

// Iterates the members of an object in document order.
class MemberIterator {
 public:
  explicit MemberIterator(JsonValue object);
  // |key| receives a string value.
  bool Next(JsonValue* key, JsonValue* value);

 private:
  const uint8_t* cur_;
};

// Iterates the elements of an array in order.
class ArrayIterator {
 public:
  explicit ArrayIterator(JsonValue array);
  bool Next(JsonValue* value);

 private:
  const uint8_t* cur_;
};

// Validates |data| as Shipside JSON with an object at the top level.
bool ParseJson(const uint8_t* data, size_t size, JsonValue* root);

// Appends the canonical form of |value| to |out|.
void AppendCanonical(JsonValue value, std::vector<uint8_t>* out);

// Compares two string values by their decoded bytes (<0, 0, >0).
int CompareDecodedStrings(JsonValue a, JsonValue b);

}  // namespace internal
}  // namespace shipside

#endif  // SHIPSIDE_SRC_JSON_H_
