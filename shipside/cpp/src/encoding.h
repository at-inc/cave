// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Strict encodings of FORMAT.md §2: hex, base64 (re-encode rule), timestamps
// and ids.

#ifndef SHIPSIDE_SRC_ENCODING_H_
#define SHIPSIDE_SRC_ENCODING_H_

#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>

namespace shipside {
namespace internal {

std::string HexEncode(const uint8_t* data, size_t size);
// Lowercase, even length. Uppercase is rejected.
bool HexDecode(const std::string& hex, std::vector<uint8_t>* out);
// Exactly |size| bytes (2 * size hex characters) into |out|.
bool HexDecodeFixed(const std::string& hex, uint8_t* out, size_t size);
// True if |s| is lowercase hex of exactly |bytes| bytes.
bool IsHexOfSize(const std::string& s, size_t bytes);

void Base64Encode(const uint8_t* data, size_t size, std::string* out);
// Accepts only input that re-encodes to exactly the same characters.
bool Base64Decode(const uint8_t* data, size_t size, std::vector<uint8_t>* out);
bool Base64Decode(const std::string& s, std::vector<uint8_t>* out);

// YYYY-MM-DDTHH:MM:SSZ, years 1970-9999, to Unix seconds.
bool ParseTimestamp(const std::string& s, uint64_t* unix_seconds);

// [a-z0-9][a-z0-9-]{0,63}
bool IsId(const std::string& s);

}  // namespace internal
}  // namespace shipside

#endif  // SHIPSIDE_SRC_ENCODING_H_
