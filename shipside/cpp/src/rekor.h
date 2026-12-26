// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Rekor pieces of FORMAT.md §4.1-§4.3: PEM SPKI keys, RFC 9162 inclusion
// proofs and signed-note checkpoints.

#ifndef SHIPSIDE_SRC_REKOR_H_
#define SHIPSIDE_SRC_REKOR_H_

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <string>
#include <vector>

#include "crypto.h"

namespace shipside {
namespace internal {

constexpr char kRekorV1Service[] = "rekor.sigstore.dev";

struct TrustedLog {
  std::string origin;  // Exact checkpoint origin unless rekor_v1 is set.
  bool rekor_v1 = false;
  Point key{};
  std::array<uint8_t, 4> key_hint{};  // first 4 bytes of SHA-256(SPKI DER)
};

// Fills |log->key_hint| from |log->key|.
void ComputeKeyHint(TrustedLog* log);

// Decodes a "-----BEGIN PUBLIC KEY-----" PEM document holding a P-256 SPKI.
bool ParsePemPublicKey(const uint8_t* pem, size_t size, Point* out);

Digest LeafHash(const uint8_t* data, size_t size);

// RFC 9162 §2.1.3.2 as written in FORMAT.md §4.2.
bool VerifyInclusion(const Digest& leaf_hash, uint64_t leaf_index,
                     uint64_t tree_size, const std::vector<Digest>& hashes,
                     const Digest& root_hash);

// FORMAT.md §4.3: true if |note| is a checkpoint by one of |logs| for
// |tree_size| and |root_hash|.
bool VerifyCheckpoint(const uint8_t* note, size_t size,
                      const std::vector<TrustedLog>& logs, uint64_t tree_size,
                      const Digest& root_hash);

}  // namespace internal
}  // namespace shipside

#endif  // SHIPSIDE_SRC_REKOR_H_
