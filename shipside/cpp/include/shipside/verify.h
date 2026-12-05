// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Shipside bundle verifier (spec/FORMAT.md, v1).
//
// The library never throws, never uses RTTI, bounds recursion and memory by
// the input size, and reports every failure as one of the spec's error codes.
// Cryptography goes only through APIs common to BoringSSL and OpenSSL 3.

#ifndef SHIPSIDE_VERIFY_H_
#define SHIPSIDE_VERIFY_H_

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <string>
#include <vector>

namespace shipside {

// A borrowed byte range. The caller keeps the bytes alive for the call.
struct Bytes {
  const uint8_t* data = nullptr;
  size_t size = 0;
};

// Verifier state for one product and channel (FORMAT.md §7.2).
struct State {
  uint64_t root_version = 0;
  uint64_t targets_version = 0;
  uint64_t floor = 0;
};

struct Inputs {
  // Payload bytes of the root metadata trusted without signature checks:
  // the compiled-in root, or Verified::root_payload of an earlier success.
  Bytes trusted_root;
  State state;
  // Current Unix time in seconds from a trusted clock.
  uint64_t now = 0;
  std::string product;
  std::string channel;
};

enum class Error {
  kParse,
  kNonCanonical,
  kSchema,
  kKeyId,
  kPayloadType,
  kRootVersion,
  kRootSignatures,
  kHolders,
  kRootExpired,
  kRootRollback,
  kTargetsSignatures,
  kTargetsExpired,
  kTargetsRollback,
  kProduct,
  kChannel,
  kNoDelegation,
  kReleaseSignatures,
  kBuilder,
  kFloor,
  kRekorEntry,
  kRekorSigner,
  kRekorInclusion,
  kRekorCheckpoint,
  kArtifact,
};

// Returns the spec's code for |error|, for example "E_PARSE".
const char* ErrorCode(Error error);

using Digest = std::array<uint8_t, 32>;

struct Artifact {
  std::string name;
  Digest sha256{};
  uint64_t size = 0;
};

struct Provenance {
  std::string artifact;
  Digest sha256{};
};

// The members of a verified release statement (FORMAT.md §6). Hex members
// that are identifiers for display are kept as their (lowercase) strings;
// digests that callers compare against are decoded.
struct Statement {
  std::string product;
  std::string channel;
  std::string version;
  uint64_t sequence = 0;
  uint64_t floor = 0;
  std::vector<Artifact> artifacts;
  struct Source {
    std::string repository;
    std::string commit;
    std::string previous_commit;
    std::string ref;
  } source;
  struct Builder {
    std::string id;
    std::vector<Provenance> provenance;
  } builder;
  // Release ids (signing digests) of the predecessors.
  std::vector<Digest> predecessors;
};

struct Verified {
  // Signing digest of the release envelope; hex of it is the release id.
  Digest release_id{};
  Statement statement;
  // Canonical payload bytes of the release statement.
  std::vector<uint8_t> statement_payload;
  // Payload bytes of the newest root: store as the next trusted root.
  std::vector<uint8_t> root_payload;
  // Canonical bytes of the statement's "custom" object.
  std::vector<uint8_t> custom_canonical;
  // State to persist after (and only after) installation has finished.
  State new_state;
};

// Verifies a bundle (FORMAT.md §7.3). Returns true on success and fills
// |*out|; on failure returns false, sets |*error| (if non-null) to the code of
// the first failing check and leaves |*out| cleared.
bool VerifyBundle(const uint8_t* bundle,
                  size_t len,
                  const Inputs& inputs,
                  Verified* out,
                  Error* error);

// Checks artifact bytes against a verified statement (FORMAT.md §7.7).
// Fails with Error::kArtifact if |name| is not listed, or size or digest
// differ.
bool VerifyArtifact(const Statement& statement,
                    const std::string& name,
                    const uint8_t* data,
                    size_t len,
                    Error* error);

// Same check given the artifact's SHA-256 and size, for callers that hash
// large files incrementally.
bool VerifyArtifactDigest(const Statement& statement,
                          const std::string& name,
                          const Digest& sha256,
                          uint64_t size,
                          Error* error);

// Lowercase hex of a digest (for example to print a release id).
std::string HexDigest(const Digest& digest);

// The `nitro` product profile (FORMAT.md Appendix A.1): SHA-384 PCR values of
// an AWS Nitro Enclave image.
struct NitroMeasurements {
  std::array<uint8_t, 48> pcr0{};
  std::array<uint8_t, 48> pcr1{};
  std::array<uint8_t, 48> pcr2{};
};

// Parses Verified::custom_canonical strictly as the nitro profile: exactly
// {"nitro":{"pcr0","pcr1","pcr2"}}, each 96 lowercase hex. Fails with
// Error::kSchema otherwise. Callers relying on the profile must use this
// rather than reading `custom` themselves.
bool GetNitroMeasurements(const uint8_t* custom_canonical,
                          size_t len,
                          NitroMeasurements* out,
                          Error* error);
bool GetNitroMeasurements(const Verified& verified,
                          NitroMeasurements* out,
                          Error* error);

}  // namespace shipside

#endif  // SHIPSIDE_VERIFY_H_
