// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Test-only signing helpers (the library itself only verifies).

#ifndef SHIPSIDE_TESTS_TEST_KEYS_H_
#define SHIPSIDE_TESTS_TEST_KEYS_H_

#include <stdint.h>

#include <string>
#include <vector>

#include "crypto.h"

namespace shipside_test {

class TestKey {
 public:
  TestKey();  // fresh random P-256 key
  ~TestKey();
  TestKey(const TestKey&) = delete;
  TestKey& operator=(const TestKey&) = delete;

  const shipside::internal::Point& point() const { return point_; }
  // DER ECDSA-Sig-Value over |digest|; |high_s| forces s > n/2.
  std::vector<uint8_t> Sign(const shipside::Digest& digest,
                            bool high_s = false) const;
  // PEM SubjectPublicKeyInfo with 64-column base64 lines.
  std::string Pem() const;

 private:
  void* key_;  // EC_KEY*
  shipside::internal::Point point_{};
};

std::string B64(const std::vector<uint8_t>& v);
std::string B64(const std::string& s);
std::vector<uint8_t> Bytes(const std::string& s);

}  // namespace shipside_test

#endif  // SHIPSIDE_TESTS_TEST_KEYS_H_
