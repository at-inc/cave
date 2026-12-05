// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0

// EC_KEY, ECDSA_do_verify and SHA256_Init are deprecated in OpenSSL 3 but are
// the API BoringSSL (and so Chromium) offers; they behave identically.
#ifndef OPENSSL_SUPPRESS_DEPRECATED
#define OPENSSL_SUPPRESS_DEPRECATED
#endif

#include "crypto.h"

#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>

namespace shipside {
namespace internal {

const uint8_t kSpkiPrefix[26] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};

namespace {

// P-256 field prime p and group order n, big-endian.
constexpr uint8_t kFieldPrime[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
constexpr uint8_t kGroupOrder[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
    0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};

bool LessThan(const uint8_t a[32], const uint8_t b[32]) {
  return memcmp(a, b, 32) < 0;
}

bool IsZero(const uint8_t a[32]) {
  uint8_t acc = 0;
  for (int i = 0; i < 32; ++i)
    acc |= a[i];
  return acc == 0;
}

// INTEGER: 02 Li v, minimal, non-negative, 1 <= Li <= 33, 1 <= v <= n - 1.
bool ParseInteger(const uint8_t* der, size_t size, size_t* pos,
                  uint8_t out[32]) {
  if (size - *pos < 2 || der[*pos] != 0x02)
    return false;
  size_t len = der[*pos + 1];
  *pos += 2;
  if (len < 1 || len > 33 || size - *pos < len)
    return false;
  const uint8_t* v = der + *pos;
  *pos += len;
  if (v[0] & 0x80)
    return false;  // negative
  if (len > 1 && v[0] == 0x00 && !(v[1] & 0x80))
    return false;  // non-minimal
  if (v[0] == 0x00 && len > 1) {
    ++v;
    --len;
  }
  if (len > 32)
    return false;
  memset(out, 0, 32);
  memcpy(out + (32 - len), v, len);
  return !IsZero(out) && LessThan(out, kGroupOrder);
}

class EcGroup {
 public:
  EcGroup() : group_(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1)) {}
  ~EcGroup() { EC_GROUP_free(group_); }
  EcGroup(const EcGroup&) = delete;
  EcGroup& operator=(const EcGroup&) = delete;
  EC_GROUP* get() const { return group_; }

 private:
  EC_GROUP* group_;
};

class EcPoint {
 public:
  explicit EcPoint(const EC_GROUP* group)
      : point_(group ? EC_POINT_new(group) : nullptr) {}
  ~EcPoint() { EC_POINT_free(point_); }
  EcPoint(const EcPoint&) = delete;
  EcPoint& operator=(const EcPoint&) = delete;
  EC_POINT* get() const { return point_; }

 private:
  EC_POINT* point_;
};

// Decodes |p| into |point|; false if it is not a valid finite point.
bool DecodePoint(const EC_GROUP* group, const uint8_t p[65], EC_POINT* point) {
  if (p[0] != 0x04 || !LessThan(p + 1, kFieldPrime) ||
      !LessThan(p + 33, kFieldPrime)) {
    return false;
  }
  if (EC_POINT_oct2point(group, point, p, 65, nullptr) != 1)
    return false;
  return EC_POINT_is_at_infinity(group, point) == 0 &&
         EC_POINT_is_on_curve(group, point, nullptr) == 1;
}

}  // namespace

Digest Sha256(const uint8_t* data, size_t size) {
  Digest out;
  static const uint8_t kEmpty = 0;
  SHA256(size ? data : &kEmpty, size, out.data());
  return out;
}

Sha256Hasher::Sha256Hasher() {
  SHA256_Init(&ctx_);
}

Sha256Hasher::~Sha256Hasher() {
  OPENSSL_cleanse(&ctx_, sizeof(ctx_));
}

void Sha256Hasher::Update(const uint8_t* data, size_t size) {
  if (size)
    SHA256_Update(&ctx_, data, size);
}

Digest Sha256Hasher::Finish() {
  Digest out;
  SHA256_Final(out.data(), &ctx_);
  return out;
}

bool IsValidPoint(const uint8_t p[65]) {
  EcGroup group;
  EcPoint point(group.get());
  bool ok = point.get() && DecodePoint(group.get(), p, point.get());
  ERR_clear_error();
  return ok;
}

bool ParseDerSignature(const uint8_t* der, size_t size, uint8_t r[32],
                       uint8_t s[32]) {
  // 30 L 02 Lr r 02 Ls s with single-byte lengths and nothing after s.
  if (!der || size < 8 || der[0] != 0x30)
    return false;
  size_t total = der[1];
  if (total >= 0x80 || size != total + 2)
    return false;
  size_t pos = 2;
  if (!ParseInteger(der, size, &pos, r) || !ParseInteger(der, size, &pos, s))
    return false;
  return pos == size;
}

bool VerifySignature(const Point& key, const Digest& digest,
                     const uint8_t* der, size_t der_size) {
  uint8_t r[32], s[32];
  if (!ParseDerSignature(der, der_size, r, s))
    return false;

  bool ok = false;
  EcGroup group;
  EcPoint point(group.get());
  EC_KEY* ec_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  ECDSA_SIG* sig = ECDSA_SIG_new();
  BIGNUM* bn_r = BN_bin2bn(r, 32, nullptr);
  BIGNUM* bn_s = BN_bin2bn(s, 32, nullptr);
  if (point.get() && ec_key && sig && bn_r && bn_s &&
      DecodePoint(group.get(), key.data(), point.get()) &&
      EC_KEY_set_public_key(ec_key, point.get()) == 1 &&
      ECDSA_SIG_set0(sig, bn_r, bn_s) == 1) {
    bn_r = nullptr;  // owned by |sig| now
    bn_s = nullptr;
    ok = ECDSA_do_verify(digest.data(), 32, sig, ec_key) == 1;
  }
  BN_free(bn_r);
  BN_free(bn_s);
  ECDSA_SIG_free(sig);
  EC_KEY_free(ec_key);
  ERR_clear_error();
  return ok;
}

}  // namespace internal
}  // namespace shipside
