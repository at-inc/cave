// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0

#ifndef OPENSSL_SUPPRESS_DEPRECATED
#define OPENSSL_SUPPRESS_DEPRECATED
#endif

#include "test_keys.h"

#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

#include "encoding.h"

namespace shipside_test {

namespace {

void AppendInteger(const BIGNUM* bn, std::vector<uint8_t>* out) {
  uint8_t buf[32];
  BN_bn2binpad(bn, buf, 32);
  size_t i = 0;
  while (i < 31 && buf[i] == 0)
    ++i;
  bool pad = buf[i] & 0x80;
  out->push_back(0x02);
  out->push_back(static_cast<uint8_t>(32 - i + (pad ? 1 : 0)));
  if (pad)
    out->push_back(0x00);
  out->insert(out->end(), buf + i, buf + 32);
}

}  // namespace

TestKey::TestKey() {
  EC_KEY* key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  EC_KEY_generate_key(key);
  EC_POINT_point2oct(EC_KEY_get0_group(key), EC_KEY_get0_public_key(key),
                     POINT_CONVERSION_UNCOMPRESSED, point_.data(), 65,
                     nullptr);
  key_ = key;
}

TestKey::~TestKey() {
  EC_KEY_free(static_cast<EC_KEY*>(key_));
}

std::vector<uint8_t> TestKey::Sign(const shipside::Digest& digest,
                                   bool high_s) const {
  EC_KEY* key = static_cast<EC_KEY*>(key_);
  {
    ECDSA_SIG* sig = ECDSA_do_sign(digest.data(), 32, key);
    const BIGNUM* r = nullptr;
    const BIGNUM* s = nullptr;
    ECDSA_SIG_get0(sig, &r, &s);
    BIGNUM* order = BN_new();
    EC_GROUP_get_order(EC_KEY_get0_group(key), order, nullptr);
    BIGNUM* half = BN_dup(order);
    BN_rshift1(half, half);
    BIGNUM* s2 = BN_dup(s);
    bool is_high = BN_cmp(s2, half) > 0;
    if (high_s && !is_high)
      BN_sub(s2, order, s);
    std::vector<uint8_t> body;
    AppendInteger(r, &body);
    AppendInteger(s2, &body);
    BN_free(s2);
    BN_free(half);
    BN_free(order);
    ECDSA_SIG_free(sig);
    std::vector<uint8_t> der = {0x30, static_cast<uint8_t>(body.size())};
    der.insert(der.end(), body.begin(), body.end());
    return der;
  }
}

std::string TestKey::Pem() const {
  std::vector<uint8_t> spki(shipside::internal::kSpkiPrefix,
                            shipside::internal::kSpkiPrefix + 26);
  spki.insert(spki.end(), point_.begin(), point_.end());
  std::string b64 = B64(spki);
  std::string pem = "-----BEGIN PUBLIC KEY-----\n";
  for (size_t i = 0; i < b64.size(); i += 64)
    pem += b64.substr(i, 64) + "\n";
  pem += "-----END PUBLIC KEY-----\n";
  return pem;
}

std::string B64(const std::vector<uint8_t>& v) {
  std::string out;
  shipside::internal::Base64Encode(v.data(), v.size(), &out);
  return out;
}

std::string B64(const std::string& s) {
  return B64(Bytes(s));
}

std::vector<uint8_t> Bytes(const std::string& s) {
  return std::vector<uint8_t>(s.begin(), s.end());
}

}  // namespace shipside_test
