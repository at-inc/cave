// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// SHA-256, P-256 points, the strict DER signature grammar of FORMAT.md §3 and
// ECDSA verification, through APIs common to BoringSSL and OpenSSL 3.

#ifndef SHIPSIDE_SRC_CRYPTO_H_
#define SHIPSIDE_SRC_CRYPTO_H_

#include <stddef.h>
#include <stdint.h>

#include <array>

#include <openssl/sha.h>

#include "shipside/verify.h"

namespace shipside {
namespace internal {

// Uncompressed SEC1 point 04 || X || Y.
using Point = std::array<uint8_t, 65>;

// The 26-byte DER prefix of a P-256 SubjectPublicKeyInfo; the point follows.
extern const uint8_t kSpkiPrefix[26];

Digest Sha256(const uint8_t* data, size_t size);

class Sha256Hasher {
 public:
  Sha256Hasher();
  ~Sha256Hasher();
  Sha256Hasher(const Sha256Hasher&) = delete;
  Sha256Hasher& operator=(const Sha256Hasher&) = delete;

  void Update(const uint8_t* data, size_t size);
  Digest Finish();

 private:
  SHA256_CTX ctx_;
};

// True if |p| is an uncompressed P-256 point on the curve (not the identity,
// coordinates below the field prime).
bool IsValidPoint(const uint8_t p[65]);

// Parses DER ECDSA-Sig-Value per FORMAT.md §3 into 32-byte big-endian r, s.
bool ParseDerSignature(const uint8_t* der, size_t size, uint8_t r[32],
                       uint8_t s[32]);

// Strict DER parse plus ECDSA P-256 verification of |digest|.
bool VerifySignature(const Point& key, const Digest& digest,
                     const uint8_t* der, size_t der_size);

}  // namespace internal
}  // namespace shipside

#endif  // SHIPSIDE_SRC_CRYPTO_H_
