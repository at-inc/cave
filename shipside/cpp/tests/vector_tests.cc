// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Runs the shared vectors under vectors/v1 (format: vectors/README.md). The
// vector files are Shipside JSON, so they are read with the library's own
// parser.

#include <dirent.h>
#include <stdio.h>
#include <string.h>

#include <algorithm>
#include <string>
#include <vector>

#include "crypto.h"
#include "encoding.h"
#include "json.h"
#include "rekor.h"
#include "shipside/verify.h"
#include "statement.h"
#include "test.h"

namespace {

using shipside::internal::ArrayIterator;
using shipside::internal::JsonValue;

struct Counter {
  int total = 0;
  int passed = 0;
  void Record(bool ok, const std::string& set, const std::string& name,
              const std::string& detail) {
    ++total;
    if (ok) {
      ++passed;
    } else {
      fprintf(stderr, "vector FAIL %s/%s: %s\n", set.c_str(), name.c_str(),
              detail.c_str());
    }
  }
};

bool ReadFile(const std::string& path, std::vector<uint8_t>* out) {
  FILE* f = fopen(path.c_str(), "rb");
  if (!f)
    return false;
  uint8_t buf[65536];
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
    out->insert(out->end(), buf, buf + n);
  bool ok = !ferror(f);
  fclose(f);
  return ok;
}

// A loaded vector file: the bytes stay alive with the views into them.
struct File {
  std::vector<uint8_t> bytes;
  JsonValue root;
  bool Load(const std::string& path) {
    return ReadFile(path, &bytes) &&
           shipside::internal::ParseJson(bytes.data(), bytes.size(), &root);
  }
};

std::string Str(JsonValue obj, const char* key) {
  JsonValue v;
  std::string s;
  if (obj.Find(key, &v))
    v.GetString(&s);
  return s;
}

uint64_t Num(JsonValue obj, const char* key) {
  JsonValue v;
  uint64_t n = 0;
  if (obj.Find(key, &v))
    v.GetUint(&n);
  return n;
}

bool Bool(JsonValue obj, const char* key) {
  JsonValue v;
  bool b = false;
  if (obj.Find(key, &v))
    v.GetBool(&b);
  return b;
}

JsonValue Member(JsonValue obj, const char* key) {
  JsonValue v;
  obj.Find(key, &v);
  return v;
}

std::vector<uint8_t> B64(JsonValue obj, const char* key) {
  std::vector<uint8_t> out;
  if (!shipside::internal::Base64Decode(Str(obj, key), &out))
    fprintf(stderr, "vector file: bad base64 in %s\n", key);
  return out;
}

std::string Hex(const uint8_t* p, size_t n) {
  return shipside::internal::HexEncode(p, n);
}

// --- bundles/*.json ----------------------------------------------------

void RunBundle(const std::string& path, Counter* c) {
  File f;
  if (!f.Load(path)) {
    c->Record(false, "bundles", path, "cannot load vector file");
    return;
  }
  std::string name = Str(f.root, "name");
  JsonValue input = Member(f.root, "input");
  JsonValue expect = Member(f.root, "expect");
  JsonValue state = Member(input, "state");
  std::vector<uint8_t> bundle = B64(input, "bundle");
  std::vector<uint8_t> trusted = B64(input, "trustedRoot");

  shipside::Inputs in;
  in.trusted_root.data = trusted.data();
  in.trusted_root.size = trusted.size();
  in.state.root_version = Num(state, "rootVersion");
  in.state.targets_version = Num(state, "targetsVersion");
  in.state.floor = Num(state, "floor");
  in.now = Num(input, "now");
  in.product = Str(input, "product");
  in.channel = Str(input, "channel");

  shipside::Verified out;
  shipside::Error error = shipside::Error::kParse;
  bool ok = shipside::VerifyBundle(bundle.data(), bundle.size(), in, &out,
                                   &error);
  std::string got =
      ok ? "ok releaseId=" + shipside::HexDigest(out.release_id) +
               " sequence=" + std::to_string(out.statement.sequence) +
               " state=" + std::to_string(out.new_state.root_version) + "," +
               std::to_string(out.new_state.targets_version) + "," +
               std::to_string(out.new_state.floor)
         : std::string("error ") + shipside::ErrorCode(error);
  std::string want;
  if (Bool(expect, "ok")) {
    JsonValue ns = Member(expect, "newState");
    want = "ok releaseId=" + Str(expect, "releaseId") +
           " sequence=" + std::to_string(Num(expect, "sequence")) +
           " state=" + std::to_string(Num(ns, "rootVersion")) + "," +
           std::to_string(Num(ns, "targetsVersion")) + "," +
           std::to_string(Num(ns, "floor"));
  } else {
    want = "error " + Str(expect, "error");
  }
  c->Record(got == want, "bundles", name, "got " + got + ", want " + want);
}

// --- json.json ---------------------------------------------------------

void RunJson(const std::string& dir, Counter* c) {
  File f;
  if (!f.Load(dir + "/json.json")) {
    c->Record(false, "json", "json.json", "cannot load");
    return;
  }
  ArrayIterator it(Member(f.root, "vectors"));
  JsonValue v;
  while (it.Next(&v)) {
    std::vector<uint8_t> input = B64(v, "input");
    JsonValue doc;
    bool valid = shipside::internal::ParseJson(input.data(), input.size(),
                                               &doc);
    bool ok = valid == Bool(v, "valid");
    std::string detail = std::string("valid=") + (valid ? "true" : "false");
    if (ok && valid) {
      std::vector<uint8_t> canonical;
      shipside::internal::AppendCanonical(doc, &canonical);
      bool is_canonical = canonical == input;
      ok = is_canonical == Bool(v, "canonical") &&
           canonical == B64(v, "canonicalForm");
      detail += std::string(" canonical=") + (is_canonical ? "true" : "false");
    }
    c->Record(ok, "json", Str(v, "name"), detail);
  }
}

// --- encodings.json ----------------------------------------------------

void RunEncodings(const std::string& dir, Counter* c) {
  File f;
  if (!f.Load(dir + "/encodings.json")) {
    c->Record(false, "encodings", "encodings.json", "cannot load");
    return;
  }
  JsonValue v;
  {
    ArrayIterator it(Member(f.root, "base64"));
    while (it.Next(&v)) {
      std::vector<uint8_t> raw = B64(v, "input"), out;
      bool valid = shipside::internal::Base64Decode(raw.data(), raw.size(),
                                                    &out);
      bool ok = valid == Bool(v, "valid") &&
                (!valid || Hex(out.data(), out.size()) == Str(v, "decoded"));
      c->Record(ok, "base64", Str(v, "name"), valid ? "valid" : "invalid");
    }
  }
  {
    ArrayIterator it(Member(f.root, "hex"));
    while (it.Next(&v)) {
      std::vector<uint8_t> raw = B64(v, "input"), out;
      bool valid = shipside::internal::HexDecode(
          std::string(raw.begin(), raw.end()), &out);
      bool ok = valid == Bool(v, "valid") &&
                (!valid || Hex(out.data(), out.size()) == Str(v, "decoded"));
      c->Record(ok, "hex", Str(v, "name"), valid ? "valid" : "invalid");
    }
  }
  {
    ArrayIterator it(Member(f.root, "timestamp"));
    while (it.Next(&v)) {
      std::vector<uint8_t> raw = B64(v, "input");
      uint64_t unix_seconds = 0;
      bool valid = shipside::internal::ParseTimestamp(
          std::string(raw.begin(), raw.end()), &unix_seconds);
      bool ok = valid == Bool(v, "valid") &&
                (!valid || unix_seconds == Num(v, "unix"));
      c->Record(ok, "timestamp", Str(v, "name"),
                valid ? std::to_string(unix_seconds) : "invalid");
    }
  }
  {
    ArrayIterator it(Member(f.root, "der"));
    while (it.Next(&v)) {
      std::vector<uint8_t> raw = B64(v, "input");
      uint8_t r[32], s[32];
      bool valid =
          shipside::internal::ParseDerSignature(raw.data(), raw.size(), r, s);
      bool ok = valid == Bool(v, "valid") &&
                (!valid || (Hex(r, 32) == Str(v, "r") &&
                            Hex(s, 32) == Str(v, "s")));
      c->Record(ok, "der", Str(v, "name"), valid ? "valid" : "invalid");
    }
  }
}

// --- merkle.json -------------------------------------------------------

void RunMerkle(const std::string& dir, Counter* c) {
  File f;
  if (!f.Load(dir + "/merkle.json")) {
    c->Record(false, "merkle", "merkle.json", "cannot load");
    return;
  }
  ArrayIterator it(Member(f.root, "vectors"));
  JsonValue v;
  while (it.Next(&v)) {
    std::vector<uint8_t> leaf = B64(v, "leaf");
    std::vector<shipside::Digest> hashes;
    ArrayIterator hit(Member(v, "hashes"));
    JsonValue h;
    bool parsed = true;
    while (hit.Next(&h)) {
      std::string hex;
      shipside::Digest d{};
      parsed = h.GetString(&hex) &&
               shipside::internal::HexDecodeFixed(hex, d.data(), 32) && parsed;
      hashes.push_back(d);
    }
    shipside::Digest root{};
    parsed = shipside::internal::HexDecodeFixed(Str(v, "rootHash"),
                                                root.data(), 32) &&
             parsed;
    bool valid = parsed && shipside::internal::VerifyInclusion(
                               shipside::internal::LeafHash(leaf.data(),
                                                            leaf.size()),
                               Num(v, "leafIndex"), Num(v, "treeSize"),
                               hashes, root);
    c->Record(valid == Bool(v, "valid"), "merkle", Str(v, "name"),
              valid ? "verified" : "rejected");
  }
}

// --- artifacts.json ----------------------------------------------------

void RunArtifacts(const std::string& dir, Counter* c) {
  File f;
  if (!f.Load(dir + "/artifacts.json")) {
    c->Record(false, "artifacts", "artifacts.json", "cannot load");
    return;
  }
  std::vector<uint8_t> payload = B64(f.root, "statement");
  JsonValue doc;
  shipside::Statement statement;
  std::vector<uint8_t> custom;
  if (!shipside::internal::ParseJson(payload.data(), payload.size(), &doc) ||
      !shipside::internal::CheckStatement(doc, &statement, &custom)) {
    c->Record(false, "artifacts", "statement", "statement does not parse");
    return;
  }
  ArrayIterator it(Member(f.root, "vectors"));
  JsonValue v;
  while (it.Next(&v)) {
    std::vector<uint8_t> bytes = B64(v, "bytes");
    JsonValue expect = Member(v, "expect");
    shipside::Error error = shipside::Error::kParse;
    bool ok = shipside::VerifyArtifact(statement, Str(v, "artifact"),
                                       bytes.data(), bytes.size(), &error);
    // The digest form must agree with the byte form.
    shipside::Digest d = shipside::internal::Sha256(bytes.data(), bytes.size());
    shipside::Error error2 = shipside::Error::kParse;
    bool ok2 = shipside::VerifyArtifactDigest(statement, Str(v, "artifact"), d,
                                              bytes.size(), &error2);
    bool want_ok = Bool(expect, "ok");
    bool pass = ok == want_ok && ok2 == want_ok &&
                (want_ok || (Str(expect, "error") == ErrorCode(error) &&
                             Str(expect, "error") == ErrorCode(error2)));
    c->Record(pass, "artifacts", Str(v, "name"),
              ok ? "ok" : ErrorCode(error));
  }
}

// --- nitro.json --------------------------------------------------------

void RunNitro(const std::string& dir, Counter* c) {
  File f;
  if (!f.Load(dir + "/nitro.json")) {
    c->Record(false, "nitro", "nitro.json", "cannot load");
    return;
  }
  ArrayIterator it(Member(f.root, "vectors"));
  JsonValue v;
  while (it.Next(&v)) {
    std::vector<uint8_t> custom = B64(v, "custom");
    JsonValue expect = Member(v, "expect");
    shipside::NitroMeasurements m;
    shipside::Error error = shipside::Error::kParse;
    bool ok = shipside::GetNitroMeasurements(custom.data(), custom.size(), &m,
                                             &error);
    bool pass;
    if (Bool(expect, "ok")) {
      pass = ok && Hex(m.pcr0.data(), 48) == Str(expect, "pcr0") &&
             Hex(m.pcr1.data(), 48) == Str(expect, "pcr1") &&
             Hex(m.pcr2.data(), 48) == Str(expect, "pcr2");
    } else {
      pass = !ok && Str(expect, "error") == ErrorCode(error);
    }
    c->Record(pass, "nitro", Str(v, "name"), ok ? "ok" : ErrorCode(error));
  }
}

}  // namespace

int RunVectorTests(const char* dir_c, int* passed) {
  *passed = 0;
  const std::string dir = dir_c;
  const std::string bundles_dir = dir + "/bundles";
  std::vector<std::string> bundles;
  if (DIR* d = opendir(bundles_dir.c_str())) {
    while (struct dirent* e = readdir(d)) {
      size_t n = strlen(e->d_name);
      if (n > 5 && strcmp(e->d_name + n - 5, ".json") == 0)
        bundles.push_back(bundles_dir + "/" + e->d_name);
    }
    closedir(d);
  }
  FILE* probe = fopen((dir + "/json.json").c_str(), "rb");
  if (bundles.empty() && !probe)
    return -1;
  if (probe)
    fclose(probe);
  std::sort(bundles.begin(), bundles.end());

  Counter c;
  for (const std::string& path : bundles)
    RunBundle(path, &c);
  int bundle_total = c.total, bundle_passed = c.passed;
  printf("vectors: bundles %d/%d\n", bundle_passed, bundle_total);
  RunJson(dir, &c);
  RunEncodings(dir, &c);
  RunMerkle(dir, &c);
  RunArtifacts(dir, &c);
  RunNitro(dir, &c);
  printf("vectors: other sets %d/%d\n", c.passed - bundle_passed,
         c.total - bundle_total);
  *passed = c.passed;
  return c.total;
}
