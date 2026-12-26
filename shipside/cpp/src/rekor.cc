// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0

#include "rekor.h"

#include <string.h>

#include <charconv>
#include <string_view>

#include "encoding.h"

namespace shipside {
namespace internal {

namespace {

constexpr char kPemBegin[] = "-----BEGIN PUBLIC KEY-----\n";
constexpr char kPemEnd[] = "\n-----END PUBLIC KEY-----";
constexpr uint8_t kSignaturePrefix[4] = {0xE2, 0x80, 0x94, 0x20};  // "— "

struct Line {
  const uint8_t* data;
  size_t size;
  bool Equals(std::string_view s) const {
    return s.size() == size && (size == 0 || memcmp(s.data(), data, size) == 0);
  }
};

// Rekor v1 signs the service name and a canonical positive int64 tree ID.
// Match the original bytes, including the separator, without normalizing.
bool IsRekorV1Origin(Line line) {
  constexpr std::string_view service = kRekorV1Service;
  std::string_view origin(reinterpret_cast<const char*>(line.data), line.size);
  if (origin.substr(0, service.size()) != service ||
      origin.substr(service.size(), 3) != " - ") {
    return false;
  }
  origin.remove_prefix(service.size() + 3);
  if (origin.empty() || origin.size() > 19 || origin.front() == '0')
    return false;
  int64_t id;
  const char* end = origin.data() + origin.size();
  auto parsed = std::from_chars(origin.data(), end, id);
  return parsed.ec == std::errc{} && parsed.ptr == end && id > 0;
}

// Splits [data, data + size) on '\n'. A trailing '\n' yields an empty last
// line, which callers ignore.
std::vector<Line> SplitLines(const uint8_t* data, size_t size) {
  std::vector<Line> lines;
  size_t start = 0;
  for (size_t i = 0; i <= size; ++i) {
    if (i == size || data[i] == '\n') {
      lines.push_back({data + start, i - start});
      start = i + 1;
    }
  }
  return lines;
}

Digest NodeHash(const Digest& left, const Digest& right) {
  uint8_t buf[65];
  buf[0] = 0x01;
  memcpy(buf + 1, left.data(), 32);
  memcpy(buf + 33, right.data(), 32);
  return Sha256(buf, sizeof(buf));
}

}  // namespace

void ComputeKeyHint(TrustedLog* log) {
  uint8_t spki[91];
  memcpy(spki, kSpkiPrefix, sizeof(kSpkiPrefix));
  memcpy(spki + sizeof(kSpkiPrefix), log->key.data(), 65);
  Digest d = Sha256(spki, sizeof(spki));
  memcpy(log->key_hint.data(), d.data(), 4);
}

bool ParsePemPublicKey(const uint8_t* pem, size_t size, Point* out) {
  const size_t begin_len = sizeof(kPemBegin) - 1;
  const size_t end_len = sizeof(kPemEnd) - 1;
  if (size > 0 && pem[size - 1] == '\n')
    --size;  // optional final newline
  if (size < begin_len + end_len || memcmp(pem, kPemBegin, begin_len) != 0 ||
      memcmp(pem + size - end_len, kPemEnd, end_len) != 0) {
    return false;
  }
  // Base64 lines of any non-zero length, separated by '\n' only; an empty
  // line is an error (FORMAT.md Appendix B.5).
  std::string b64;
  bool line_empty = true;
  for (size_t i = begin_len; i < size - end_len; ++i) {
    if (pem[i] == '\n') {
      if (line_empty)
        return false;
      line_empty = true;
      continue;
    }
    line_empty = false;
    b64.push_back(static_cast<char>(pem[i]));
  }
  if (line_empty)
    return false;
  std::vector<uint8_t> der;
  if (!Base64Decode(b64, &der) || der.size() != 91 ||
      memcmp(der.data(), kSpkiPrefix, sizeof(kSpkiPrefix)) != 0) {
    return false;
  }
  memcpy(out->data(), der.data() + sizeof(kSpkiPrefix), 65);
  return IsValidPoint(out->data());
}

Digest LeafHash(const uint8_t* data, size_t size) {
  Sha256Hasher h;
  const uint8_t zero = 0x00;
  h.Update(&zero, 1);
  h.Update(data, size);
  return h.Finish();
}

bool VerifyInclusion(const Digest& leaf_hash, uint64_t leaf_index,
                     uint64_t tree_size, const std::vector<Digest>& hashes,
                     const Digest& root_hash) {
  if (leaf_index >= tree_size)
    return false;
  uint64_t fn = leaf_index;
  uint64_t sn = tree_size - 1;
  Digest r = leaf_hash;
  for (const Digest& p : hashes) {
    if (sn == 0)
      return false;
    if ((fn & 1) || fn == sn) {
      r = NodeHash(p, r);
      if (!(fn & 1)) {
        while (!(fn & 1) && fn != 0) {
          fn >>= 1;
          sn >>= 1;
        }
      }
    } else {
      r = NodeHash(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn == 0 && r == root_hash;
}

bool VerifyCheckpoint(const uint8_t* note, size_t size,
                      const std::vector<TrustedLog>& logs, uint64_t tree_size,
                      const Digest& root_hash) {
  size_t split = 0;
  bool found = false;
  for (size_t i = 0; i + 1 < size; ++i) {
    if (note[i] == '\n' && note[i + 1] == '\n') {
      split = i;
      found = true;
      break;
    }
  }
  if (!found)
    return false;

  // Text: everything before the blank line plus one '\n'.
  const size_t text_size = split + 1;
  std::vector<Line> text_lines = SplitLines(note, split);
  if (text_lines.size() < 3)
    return false;

  std::vector<const TrustedLog*> candidates;
  for (const TrustedLog& log : logs) {
    if (log.rekor_v1 ? IsRekorV1Origin(text_lines[0])
                     : text_lines[0].Equals(log.origin))
      candidates.push_back(&log);
  }
  if (candidates.empty())
    return false;
  if (!text_lines[1].Equals(std::to_string(tree_size)))
    return false;
  std::vector<uint8_t> hash;
  if (!Base64Decode(text_lines[2].data, text_lines[2].size, &hash) ||
      hash.size() != 32 || memcmp(hash.data(), root_hash.data(), 32) != 0) {
    return false;
  }

  const Digest text_digest = Sha256(note, text_size);
  std::vector<Line> sig_lines =
      SplitLines(note + split + 2, size - split - 2);
  for (const Line& line : sig_lines) {
    if (line.size < 4 || memcmp(line.data, kSignaturePrefix, 4) != 0)
      continue;
    // "— <name> <base64>": a non-empty name without spaces and exactly one
    // space before the base64 of hint || DER (Appendix B.9). Lines of any
    // other shape are ignored.
    size_t space = 0;
    int spaces = 0;
    for (size_t i = 4; i < line.size; ++i) {
      if (line.data[i] == ' ') {
        space = i;
        ++spaces;
      }
    }
    if (spaces != 1 || space == 4)
      continue;
    std::vector<uint8_t> blob;
    if (!Base64Decode(line.data + space + 1, line.size - space - 1, &blob) ||
        blob.size() < 4) {
      continue;
    }
    const Line name{line.data + 4, space - 4};
    for (const TrustedLog* log : candidates) {
      if (log->rekor_v1 && !name.Equals(kRekorV1Service))
        continue;
      if (memcmp(blob.data(), log->key_hint.data(), 4) == 0 &&
          VerifySignature(log->key, text_digest, blob.data() + 4,
                          blob.size() - 4)) {
        return true;
      }
    }
  }
  return false;
}

}  // namespace internal
}  // namespace shipside
