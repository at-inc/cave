// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// The verification algorithm of FORMAT.md §7. Step numbers in comments refer
// to §7.3.

#include "shipside/verify.h"

#include <string.h>

#include <algorithm>
#include <initializer_list>
#include <map>
#include <utility>

#include "crypto.h"
#include "encoding.h"
#include "json.h"
#include "rekor.h"
#include "statement.h"

namespace shipside {

namespace {

using internal::ArrayIterator;
using internal::JsonValue;
using internal::MemberIterator;
using internal::Point;
using internal::TrustedLog;

constexpr size_t kMaxBundleSize = 8 * 1024 * 1024;
constexpr size_t kMaxPayloadSize = 1024 * 1024;
constexpr char kBundleMediaType[] = "application/vnd.shipside.bundle.v1+json";
constexpr char kTufType[] = "application/vnd.tuf+json";
constexpr char kReleaseType[] = "application/vnd.shipside.release.v1+json";

using KeyMap = std::map<std::string, Point>;

struct Role {
  std::vector<std::string> keyids;
  uint64_t threshold = 0;
};

// One person (or sealed device) with one or two keys (§3.1).
struct Holder {
  std::string id;
  std::vector<std::string> keyids;
  std::vector<Point> points;  // distinct, resolved from |keyids|
  bool root_only = false;
  bool recovery = false;
};

struct Root {
  uint64_t version = 0;
  uint64_t expires = 0;
  KeyMap keys;
  Role root;
  Role targets;
  std::vector<TrustedLog> logs;
  // x-shipside.holders. Without a registry every point is its own holder.
  bool has_registry = false;
  std::vector<Holder> holders;
};

struct DelegatedRole {
  std::string name;
  Role role;
  std::vector<std::string> paths;
  std::vector<std::string> full_review_channels;  // x-shipside-full-review
};

struct ApprovedBuilder {
  std::string id;
  std::vector<std::string> products;
};

struct Targets {
  uint64_t version = 0;
  uint64_t expires = 0;
  KeyMap keys;
  // Key ids in delegations.keys whose object has x-shipside-review "full".
  std::vector<std::string> full_review_keyids;
  std::vector<DelegatedRole> roles;
  std::vector<ApprovedBuilder> builders;
};

struct Signature {
  std::string keyid;
  std::string sig;
};

struct Envelope {
  std::vector<uint8_t> payload;
  JsonValue doc;  // view into |payload|
  Digest digest{};
  std::vector<Signature> signatures;
  JsonValue rekor;  // view into the bundle
};

// Records |code| and returns false, so checks read `return Fail(e, ...)`.
bool Fail(Error* e, Error code) {
  *e = code;
  return false;
}

// --- Member helpers ------------------------------------------------------

bool GetString(JsonValue obj, const char* key, std::string* out) {
  JsonValue v;
  return obj.Find(key, &v) && v.GetString(out);
}

bool GetUint(JsonValue obj, const char* key, uint64_t* out) {
  JsonValue v;
  return obj.Find(key, &v) && v.GetUint(out);
}

bool GetObject(JsonValue obj, const char* key, JsonValue* out) {
  return obj.Find(key, out) && out->is_object();
}

bool GetArray(JsonValue obj, const char* key, JsonValue* out) {
  return obj.Find(key, out) && out->is_array();
}

bool GetTimestamp(JsonValue obj, const char* key, uint64_t* out) {
  std::string s;
  return GetString(obj, key, &s) && internal::ParseTimestamp(s, out);
}

// True if every member of |obj| is one of |allowed| (closed schemas, §6).
bool OnlyMembers(JsonValue obj, std::initializer_list<const char*> allowed) {
  MemberIterator it(obj);
  JsonValue k, v;
  while (it.Next(&k, &v)) {
    bool known = false;
    for (const char* name : allowed)
      known = known || k.StringEquals(name);
    if (!known)
      return false;
  }
  return true;
}

// An array of strings with a size in [min, max]; optionally all ids.
bool GetStringArray(JsonValue arr, size_t min, size_t max, bool ids,
                    std::vector<std::string>* out) {
  if (!arr.is_array())
    return false;
  out->clear();
  ArrayIterator it(arr);
  JsonValue v;
  while (it.Next(&v)) {
    if (out->size() == max)
      return false;
    std::string s;
    if (!v.GetString(&s) || (ids && !internal::IsId(s)))
      return false;
    out->push_back(std::move(s));
  }
  return out->size() >= min;
}

bool HasDuplicates(std::vector<std::string> v) {
  std::sort(v.begin(), v.end());
  return std::adjacent_find(v.begin(), v.end()) != v.end();
}

bool Contains(const std::vector<std::string>& v, const std::string& s) {
  return std::find(v.begin(), v.end(), s) != v.end();
}

bool ParsePointHex(const std::string& hex, Point* out) {
  return internal::HexDecodeFixed(hex, out->data(), out->size()) &&
         internal::IsValidPoint(out->data());
}

// --- §3 keys -------------------------------------------------------------

bool ParseKeyObject(JsonValue key, Point* point) {
  if (!key.is_object())
    return false;
  JsonValue v;
  if (!key.Find("keytype", &v) || !v.StringEquals("ecdsa"))
    return false;
  if (!key.Find("scheme", &v) || !v.StringEquals("ecdsa-sha2-nistp256"))
    return false;
  JsonValue keyval;
  std::string pub;
  if (!GetObject(key, "keyval", &keyval) ||
      !GetString(keyval, "public", &pub) || !ParsePointHex(pub, point)) {
    return false;
  }
  if (key.Find("x-shipside-hardware", &v) &&
      !v.StringEquals("yubikey-piv") && !v.StringEquals("secure-enclave") &&
      !v.StringEquals("dev")) {
    return false;
  }
  // Appendix B.18: the only x-shipside-review value is "full".
  if (key.Find("x-shipside-review", &v) && !v.StringEquals("full"))
    return false;
  return true;
}

// A key map: each member a key object stored under its key id. Only the
// schema is checked here; CheckKeyIds runs after the whole document's schema
// (FORMAT.md Appendix B.1).
bool ParseKeyMap(JsonValue map, KeyMap* out,
                 std::vector<std::string>* full_review = nullptr) {
  if (!map.is_object())
    return false;
  MemberIterator it(map);
  JsonValue k, v, review;
  while (it.Next(&k, &v)) {
    Point point;
    if (!ParseKeyObject(v, &point))
      return false;
    std::string keyid;
    k.GetString(&keyid);
    (*out)[keyid] = point;
    if (full_review && v.Find("x-shipside-review", &review) &&
        review.StringEquals("full")) {
      full_review->push_back(keyid);
    }
  }
  return true;
}

bool ContainsPoint(const std::vector<Point>& v, const Point& p) {
  return std::find(v.begin(), v.end(), p) != v.end();
}

// The holder |p| is listed under, or null (no registry, or not listed).
const Holder* HolderOf(const Root& root, const Point& p) {
  for (const Holder& h : root.holders) {
    if (ContainsPoint(h.points, p))
      return &h;
  }
  return nullptr;
}

const Holder* FindHolder(const Root& root, const std::string& id) {
  for (const Holder& h : root.holders) {
    if (h.id == id)
      return &h;
  }
  return nullptr;
}

// Pass 1 of the registry (shape only, Appendix B.17-B.18): holder ids, 1 or
// 2 distinct key id strings, optional booleans rootOnly and recovery (absent
// means false).
bool ParseHolderShape(JsonValue registry, Root* root) {
  if (!registry.is_object())
    return false;
  root->has_registry = true;
  MemberIterator it(registry);
  JsonValue k, v, keys, flag;
  while (it.Next(&k, &v)) {
    Holder h;
    k.GetString(&h.id);
    if (!internal::IsId(h.id) || !v.is_object() ||
        !GetArray(v, "keys", &keys) ||
        !GetStringArray(keys, 1, 2, false, &h.keyids) ||
        HasDuplicates(h.keyids)) {
      return false;
    }
    if (v.Find("rootOnly", &flag) && !flag.GetBool(&h.root_only))
      return false;
    if (v.Find("recovery", &flag) && !flag.GetBool(&h.recovery))
      return false;
    root->holders.push_back(std::move(h));
  }
  return true;
}

// Pass 3 of the registry (after key ids): resolve points; at most 2 distinct
// points per holder; no point under two holders; every key under exactly one
// holder; rootOnly holders only in roles.root.
bool ResolveHolders(Root* root) {
  for (Holder& h : root->holders) {
    for (const std::string& keyid : h.keyids) {
      auto key = root->keys.find(keyid);
      if (key == root->keys.end())
        return false;
      if (!ContainsPoint(h.points, key->second))
        h.points.push_back(key->second);
    }
    if (h.points.empty() || h.points.size() > 2)
      return false;
  }
  for (size_t i = 0; i < root->holders.size(); ++i) {
    for (size_t j = i + 1; j < root->holders.size(); ++j) {
      for (const Point& p : root->holders[i].points) {
        if (ContainsPoint(root->holders[j].points, p))
          return false;
      }
    }
  }
  for (const auto& key : root->keys) {
    if (!HolderOf(*root, key.second))
      return false;
  }
  for (const std::string& keyid : root->targets.keyids) {
    const Holder* h = HolderOf(*root, root->keys.find(keyid)->second);
    if (h && h->root_only)
      return false;
  }
  return true;
}

// True if every key in |map| (already schema-checked) is stored under
// hex(SHA-256(canonical(key object))).
bool CheckKeyIds(JsonValue map) {
  MemberIterator it(map);
  JsonValue k, v;
  while (it.Next(&k, &v)) {
    std::vector<uint8_t> canonical;
    internal::AppendCanonical(v, &canonical);
    Digest id = internal::Sha256(canonical.data(), canonical.size());
    if (!k.StringEquals(internal::HexEncode(id.data(), id.size())))
      return false;
  }
  return true;
}

// keyids (1 to 16 distinct strings, each in |keys|) and threshold.
bool ParseRole(JsonValue role, const KeyMap& keys, Role* out) {
  JsonValue keyids;
  if (!role.is_object() || !GetArray(role, "keyids", &keyids) ||
      !GetStringArray(keyids, 1, 16, false, &out->keyids) ||
      HasDuplicates(out->keyids)) {
    return false;
  }
  for (const std::string& id : out->keyids) {
    if (keys.find(id) == keys.end())
      return false;
  }
  return GetUint(role, "threshold", &out->threshold) && out->threshold >= 1 &&
         out->threshold <= out->keyids.size();
}

// --- §5.1 root -----------------------------------------------------------

bool CheckRoot(JsonValue doc, Root* root, Error* e) {
  JsonValue v;
  if (!doc.Find("_type", &v) || !v.StringEquals("root") ||
      !GetUint(doc, "version", &root->version) || root->version < 1 ||
      !GetTimestamp(doc, "expires", &root->expires)) {
    return Fail(e, Error::kSchema);
  }
  JsonValue keys;
  if (!doc.Find("keys", &keys) || !ParseKeyMap(keys, &root->keys))
    return Fail(e, Error::kSchema);
  JsonValue roles, role;
  if (!GetObject(doc, "roles", &roles) || !roles.Find("root", &role) ||
      !ParseRole(role, root->keys, &root->root) ||
      !roles.Find("targets", &role) ||
      !ParseRole(role, root->keys, &root->targets)) {
    return Fail(e, Error::kSchema);
  }
  JsonValue ext, logs;
  if (!GetObject(doc, "x-shipside", &ext) || !GetArray(ext, "logs", &logs))
    return Fail(e, Error::kSchema);
  ArrayIterator it(logs);
  while (it.Next(&v)) {
    TrustedLog log;
    std::string pub;
    if (root->logs.size() == 8 || !v.is_object() ||
        !GetString(v, "public", &pub) || !ParsePointHex(pub, &log.key)) {
      return Fail(e, Error::kSchema);
    }
    JsonValue service, origin;
    if (v.Find("rekorV1", &service)) {
      if (!service.StringEquals(internal::kRekorV1Service) ||
          v.Find("origin", &origin)) {
        return Fail(e, Error::kSchema);
      }
      log.rekor_v1 = true;
    } else if (!GetString(v, "origin", &log.origin) || log.origin.empty()) {
      return Fail(e, Error::kSchema);
    }
    internal::ComputeKeyHint(&log);
    root->logs.push_back(std::move(log));
  }
  if (root->logs.empty())
    return Fail(e, Error::kSchema);
  JsonValue registry;
  if (ext.Find("holders", &registry) && !ParseHolderShape(registry, root))
    return Fail(e, Error::kSchema);
  if (!CheckKeyIds(keys))
    return Fail(e, Error::kKeyId);
  if (root->has_registry && !ResolveHolders(root))
    return Fail(e, Error::kSchema);
  return true;
}

// --- §5.2 targets --------------------------------------------------------

bool CheckTargets(JsonValue doc, Targets* t, Error* e) {
  JsonValue v;
  if (!doc.Find("_type", &v) || !v.StringEquals("targets") ||
      !GetUint(doc, "version", &t->version) || t->version < 1 ||
      !GetTimestamp(doc, "expires", &t->expires)) {
    return Fail(e, Error::kSchema);
  }
  JsonValue delegations, keys;
  if (!GetObject(doc, "delegations", &delegations) ||
      !delegations.Find("keys", &keys) ||
      !ParseKeyMap(keys, &t->keys, &t->full_review_keyids)) {
    return Fail(e, Error::kSchema);
  }
  JsonValue roles;
  if (!GetArray(delegations, "roles", &roles))
    return Fail(e, Error::kSchema);
  ArrayIterator it(roles);
  while (it.Next(&v)) {
    DelegatedRole role;
    JsonValue paths, terminating;
    if (t->roles.size() == 64 || !v.is_object() ||
        !GetString(v, "name", &role.name) || !internal::IsId(role.name) ||
        !ParseRole(v, t->keys, &role.role) || !GetArray(v, "paths", &paths) ||
        !GetStringArray(paths, 1, 64, false, &role.paths) ||
        !v.Find("terminating", &terminating) || !terminating.is_bool()) {
      return Fail(e, Error::kSchema);
    }
    JsonValue full_review;
    if (v.Find("x-shipside-full-review", &full_review) &&
        !GetStringArray(full_review, 0, 16, true,
                        &role.full_review_channels)) {
      return Fail(e, Error::kSchema);
    }
    t->roles.push_back(std::move(role));
  }
  // Unique role names, and no string twice among all roles' paths, so no
  // role can hide behind another (§5.2, Appendix B.15).
  {
    std::vector<std::string> names, paths;
    for (const DelegatedRole& role : t->roles) {
      names.push_back(role.name);
      paths.insert(paths.end(), role.paths.begin(), role.paths.end());
    }
    if (HasDuplicates(std::move(names)) || HasDuplicates(std::move(paths)))
      return Fail(e, Error::kSchema);
  }
  JsonValue ext, builders;
  if (!GetObject(doc, "x-shipside", &ext) ||
      !GetArray(ext, "builders", &builders)) {
    return Fail(e, Error::kSchema);
  }
  ArrayIterator bit(builders);
  std::vector<std::string> ids;
  while (bit.Next(&v)) {
    ApprovedBuilder b;
    JsonValue products;
    if (t->builders.size() == 64 || !v.is_object() ||
        !GetString(v, "id", &b.id) || b.id.empty() || b.id.size() > 256 ||
        Contains(ids, b.id) || !GetArray(v, "products", &products) ||
        !GetStringArray(products, 0, SIZE_MAX, true, &b.products)) {
      return Fail(e, Error::kSchema);
    }
    ids.push_back(b.id);
    t->builders.push_back(std::move(b));
  }
  if (!CheckKeyIds(keys))
    return Fail(e, Error::kKeyId);
  return true;
}

// --- §6 release statement ------------------------------------------------

bool IsArtifactName(const std::string& s) {
  if (s.empty() || s.size() > 128 || s == "." || s == "..")
    return false;
  for (char c : s) {
    bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    if (!ok)
      return false;
  }
  return true;
}

bool GetDigestHex(JsonValue obj, const char* key, Digest* out) {
  std::string s;
  return GetString(obj, key, &s) &&
         internal::HexDecodeFixed(s, out->data(), out->size());
}

}  // namespace

bool internal::CheckStatement(JsonValue doc, Statement* s,
                              std::vector<uint8_t>* custom) {
  if (!OnlyMembers(doc, {"_type", "product", "channel", "version", "sequence",
                         "floor", "artifacts", "source", "builder",
                         "predecessors", "custom"})) {
    return false;
  }
  JsonValue v;
  if (!doc.Find("_type", &v) || !v.StringEquals("shipside/release/v1"))
    return false;
  if (!GetString(doc, "product", &s->product) || !internal::IsId(s->product) ||
      !GetString(doc, "channel", &s->channel) || !internal::IsId(s->channel))
    return false;
  if (!GetString(doc, "version", &s->version) || s->version.empty() ||
      s->version.size() > 64)
    return false;
  if (!GetUint(doc, "sequence", &s->sequence) || s->sequence < 1 ||
      !GetUint(doc, "floor", &s->floor) || s->floor > s->sequence)
    return false;

  JsonValue artifacts;
  if (!GetArray(doc, "artifacts", &artifacts))
    return false;
  ArrayIterator ait(artifacts);
  while (ait.Next(&v)) {
    Artifact a;
    if (s->artifacts.size() == 64 || !v.is_object() ||
        !OnlyMembers(v, {"name", "sha256", "size"}) ||
        !GetString(v, "name", &a.name) || !IsArtifactName(a.name) ||
        !GetDigestHex(v, "sha256", &a.sha256) ||
        !GetUint(v, "size", &a.size)) {
      return false;
    }
    for (const Artifact& other : s->artifacts) {
      if (other.name == a.name)
        return false;
    }
    s->artifacts.push_back(std::move(a));
  }
  if (s->artifacts.empty())
    return false;

  JsonValue predecessors;
  if (!GetArray(doc, "predecessors", &predecessors))
    return false;
  ArrayIterator pit(predecessors);
  while (pit.Next(&v)) {
    std::string hex;
    Digest d;
    if (s->predecessors.size() == 16 || !v.GetString(&hex) ||
        !internal::HexDecodeFixed(hex, d.data(), d.size()) ||
        std::find(s->predecessors.begin(), s->predecessors.end(), d) !=
            s->predecessors.end()) {
      return false;
    }
    s->predecessors.push_back(d);
  }

  JsonValue source;
  Statement::Source& src = s->source;
  if (!GetObject(doc, "source", &source) ||
      !OnlyMembers(source, {"repository", "commit", "previousCommit", "ref"}) ||
      !GetString(source, "repository", &src.repository) ||
      src.repository.size() < 9 || src.repository.size() > 256 ||
      src.repository.compare(0, 8, "https://") != 0 ||
      !GetString(source, "commit", &src.commit) ||
      !internal::IsHexOfSize(src.commit, 20) ||
      !GetString(source, "previousCommit", &src.previous_commit) ||
      !GetString(source, "ref", &src.ref) || src.ref.size() > 256) {
    return false;
  }
  if (!internal::IsHexOfSize(src.previous_commit, 20) &&
      !(src.previous_commit.empty() && s->predecessors.empty())) {
    return false;
  }

  JsonValue builder, provenance;
  if (!GetObject(doc, "builder", &builder) ||
      !OnlyMembers(builder, {"id", "provenance"}) ||
      !GetString(builder, "id", &s->builder.id) || s->builder.id.empty() ||
      s->builder.id.size() > 256 ||
      !GetArray(builder, "provenance", &provenance)) {
    return false;
  }
  ArrayIterator prit(provenance);
  while (prit.Next(&v)) {
    Provenance p;
    if (s->builder.provenance.size() == 64 || !v.is_object() ||
        !OnlyMembers(v, {"artifact", "sha256"}) ||
        !GetString(v, "artifact", &p.artifact) ||
        !GetDigestHex(v, "sha256", &p.sha256)) {
      return false;
    }
    bool listed = false;
    for (const Artifact& a : s->artifacts)
      listed = listed || a.name == p.artifact;
    if (!listed)
      return false;
    s->builder.provenance.push_back(std::move(p));
  }

  JsonValue custom_value;
  if (!GetObject(doc, "custom", &custom_value))
    return false;
  internal::AppendCanonical(custom_value, custom);
  return true;
}

namespace {

// --- §7.4 envelopes ------------------------------------------------------

bool OpenEnvelope(JsonValue env, const char* type, Envelope* out, Error* e) {
  JsonValue payload_type, payload, sigs;
  std::string payload_b64;
  if (!env.is_object() || !env.Find("payloadType", &payload_type) ||
      !payload_type.is_string() || !env.Find("payload", &payload) ||
      !payload.GetString(&payload_b64) || !GetArray(env, "signatures", &sigs) ||
      !GetObject(env, "rekor", &out->rekor)) {
    return Fail(e, Error::kSchema);
  }
  ArrayIterator it(sigs);
  JsonValue v;
  while (it.Next(&v)) {
    Signature sig;
    if (out->signatures.size() == 16 || !v.is_object() ||
        !GetString(v, "keyid", &sig.keyid) || !GetString(v, "sig", &sig.sig)) {
      return Fail(e, Error::kSchema);
    }
    out->signatures.push_back(std::move(sig));
  }
  if (out->signatures.empty())
    return Fail(e, Error::kSchema);

  if (!payload_type.StringEquals(type))
    return Fail(e, Error::kPayloadType);

  if (!internal::Base64Decode(payload_b64, &out->payload))
    return Fail(e, Error::kSchema);
  if (out->payload.size() > kMaxPayloadSize ||
      !internal::ParseJson(out->payload.data(), out->payload.size(),
                           &out->doc)) {
    return Fail(e, Error::kParse);
  }
  std::vector<uint8_t> canonical;
  internal::AppendCanonical(out->doc, &canonical);
  if (canonical != out->payload)
    return Fail(e, Error::kNonCanonical);

  // PAE: "DSSEv1" SP len(type) SP type SP len(payload) SP payload.
  std::string header = "DSSEv1 " + std::to_string(strlen(type)) + " " + type +
                       " " + std::to_string(out->payload.size()) + " ";
  internal::Sha256Hasher h;
  h.Update(reinterpret_cast<const uint8_t*>(header.data()), header.size());
  h.Update(out->payload.data(), out->payload.size());
  out->digest = h.Finish();
  return true;
}

// --- §3 threshold counting ---------------------------------------------

struct Count {
  size_t holders = 0;                      // distinct holders of signed keys
  std::vector<Point> points;               // counted keys (for Rekor)
  std::vector<std::string> signed_keyids;  // role key ids that signed
};

// A role key signed when a signature names its key id and verifies. The count
// is the number of distinct holders of the signed keys, resolved by point in
// |holder_root|'s registry; without one every point is its own holder.
Count CountSignatures(const Envelope& env, const Role& role,
                      const KeyMap& keys, const Root& holder_root) {
  Count c;
  for (const std::string& keyid : role.keyids) {
    auto key = keys.find(keyid);
    if (key == keys.end())
      continue;
    const Point& point = key->second;
    for (const Signature& sig : env.signatures) {
      if (sig.keyid != keyid)
        continue;
      std::vector<uint8_t> der;
      if (internal::Base64Decode(sig.sig, &der) &&
          internal::VerifySignature(point, env.digest, der.data(),
                                    der.size())) {
        c.signed_keyids.push_back(keyid);
        if (!ContainsPoint(c.points, point))
          c.points.push_back(point);
        break;
      }
    }
  }
  if (!holder_root.has_registry) {
    c.holders = c.points.size();  // every point is its own holder
    return c;
  }
  std::vector<const Holder*> holders;
  for (const Point& p : c.points) {
    const Holder* h = HolderOf(holder_root, p);
    // With a registry every role key is under a holder (§5.1, §7.3 step 3),
    // so this cannot happen; refuse rather than count such a key.
    if (!h)
      continue;
    if (std::find(holders.begin(), holders.end(), h) == holders.end())
      holders.push_back(h);
  }
  c.holders = holders.size();
  return c;
}

// History (§7.3 step 2.5): across every root walked, a point is only ever
// under one holder id, and a holder id once removed never reappears.
struct HolderHistory {
  std::vector<std::pair<Point, std::string>> points;  // point -> holder id
  std::vector<std::string> removed;                    // retired holder ids
};

// Records |root|'s registry; |prev| is the root it replaces (null for the
// trusted root). False if |root| breaks the history.
bool RecordHolders(const Root* prev, const Root& root,
                   HolderHistory* history) {
  for (const Holder& h : root.holders) {
    if (Contains(history->removed, h.id))
      return false;
    for (const Point& p : h.points) {
      bool seen = false;
      for (const auto& entry : history->points) {
        if (entry.first == p) {
          if (entry.second != h.id)
            return false;
          seen = true;
        }
      }
      if (!seen)
        history->points.emplace_back(p, h.id);
    }
  }
  if (prev) {
    for (const Holder& h : prev->holders) {
      if (!FindHolder(root, h.id) && !Contains(history->removed, h.id))
        history->removed.push_back(h.id);
    }
  }
  return true;
}

// §7.3 step 2.5, for a new root |next| with a registry replacing |old|.
bool CheckHolderRules(const Envelope& env, const Root& old,
                      const Root& next) {
  // Points with a valid signature on |env|, by a key id of either root.
  std::vector<Point> valid;
  for (const Signature& sig : env.signatures) {
    auto key = old.keys.find(sig.keyid);
    if (key == old.keys.end()) {
      key = next.keys.find(sig.keyid);
      if (key == next.keys.end())
        continue;
    }
    std::vector<uint8_t> der;
    if (!ContainsPoint(valid, key->second) &&
        internal::Base64Decode(sig.sig, &der) &&
        internal::VerifySignature(key->second, env.digest, der.data(),
                                  der.size())) {
      valid.push_back(key->second);
    }
  }
  std::vector<Point> old_points;
  for (const auto& key : old.keys) {
    if (!ContainsPoint(old_points, key.second))
      old_points.push_back(key.second);
  }
  // Proof of possession for every new point.
  for (const auto& key : next.keys) {
    if (!ContainsPoint(old_points, key.second) &&
        !ContainsPoint(valid, key.second)) {
      return false;
    }
  }
  // First registry (R has none): a naming of the existing signers. Every
  // point of R stays, no holder holds two points of R, and every point of R
  // signs (which is also consent for keys grouped with it). No recovery.
  if (!old.has_registry) {
    for (const Point& p : old_points) {
      bool kept = false;
      for (const auto& key : next.keys)
        kept = kept || key.second == p;
      if (!kept || !ContainsPoint(valid, p))
        return false;
    }
    for (const Holder& h : next.holders) {
      int from_old = 0;
      for (const Point& p : h.points)
        from_old += ContainsPoint(old_points, p) ? 1 : 0;
      if (from_old > 1)
        return false;
    }
    return true;
  }
  // No renames: removing a holder of R and adding one not in R in the same
  // version.
  {
    bool removed = false, added = false;
    for (const Holder& h : old.holders)
      removed = removed || !FindHolder(next, h.id);
    for (const Holder& h : next.holders)
      added = added || !FindHolder(old, h.id);
    if (removed && added)
      return false;
  }
  // A rootOnly holder stays rootOnly (Appendix B.20).
  for (const Holder& h : old.holders) {
    const Holder* after = FindHolder(next, h.id);
    if (h.root_only && after && !after->root_only)
      return false;
  }
  // No moves between holders.
  for (const auto& key : next.keys) {
    const Holder* before = HolderOf(old, key.second);
    const Holder* after = HolderOf(next, key.second);
    if (before && after && before->id != after->id)
      return false;
  }
  // Consent of a holder whose key set gains a point (by any of its points in
  // R, including one that |next| removes), or a fresh recovery marker with
  // disjoint old and new points.
  for (const Holder& h : next.holders) {
    const Holder* before = FindHolder(old, h.id);
    if (!before)
      continue;
    bool gains = false, disjoint = true;
    for (const Point& p : h.points) {
      bool kept = ContainsPoint(before->points, p);
      gains = gains || !kept;
      disjoint = disjoint && !kept;
    }
    if (!gains)
      continue;
    bool consent = false;
    for (const Point& p : before->points)
      consent = consent || ContainsPoint(valid, p);
    // A recovery marker excuses consent only if it is fresh (not already
    // set in R).
    if (!consent && !(h.recovery && !before->recovery && disjoint))
      return false;
  }
  return true;
}

// --- §7.5 Rekor ----------------------------------------------------------

bool DecodeBase64Member(JsonValue obj, const char* key,
                        std::vector<uint8_t>* out) {
  std::string s;
  return GetString(obj, key, &s) && internal::Base64Decode(s, out);
}

// §4.1 "under": the entry's key is one of |counted| and its signature by
// that key verifies over the digest.
bool EntryUnderCountedKey(JsonValue spec, const Digest& digest,
                          const std::vector<Point>& counted) {
  JsonValue signature, public_key;
  std::vector<uint8_t> pem, der;
  Point point;
  if (!GetObject(spec, "signature", &signature) ||
      !GetObject(signature, "publicKey", &public_key) ||
      !DecodeBase64Member(public_key, "content", &pem) ||
      !internal::ParsePemPublicKey(pem.data(), pem.size(), &point) ||
      std::find(counted.begin(), counted.end(), point) == counted.end() ||
      !DecodeBase64Member(signature, "content", &der)) {
    return false;
  }
  return internal::VerifySignature(point, digest, der.data(), der.size());
}

bool CheckRekor(JsonValue rekor, const Digest& digest,
                const std::vector<Point>& counted,
                const std::vector<TrustedLog>& logs, Error* e) {
  // 1. Shape.
  uint64_t log_index, leaf_index, tree_size;
  Digest root_hash;
  JsonValue hashes_value;
  std::vector<uint8_t> body, checkpoint;
  if (!GetUint(rekor, "logIndex", &log_index) ||
      !GetUint(rekor, "leafIndex", &leaf_index) ||
      !GetUint(rekor, "treeSize", &tree_size) ||
      !GetDigestHex(rekor, "rootHash", &root_hash) ||
      !GetArray(rekor, "hashes", &hashes_value)) {
    return Fail(e, Error::kSchema);
  }
  std::vector<Digest> hashes;
  ArrayIterator it(hashes_value);
  JsonValue v;
  while (it.Next(&v)) {
    std::string hex;
    Digest d;
    if (hashes.size() == 64 || !v.GetString(&hex) ||
        !internal::HexDecodeFixed(hex, d.data(), d.size())) {
      return Fail(e, Error::kSchema);
    }
    hashes.push_back(d);
  }
  if (!DecodeBase64Member(rekor, "body", &body) ||
      !DecodeBase64Member(rekor, "checkpoint", &checkpoint)) {
    return Fail(e, Error::kSchema);
  }

  // 2. Entry for the digest.
  JsonValue entry, spec, data, hash;
  if (!internal::ParseJson(body.data(), body.size(), &entry) ||
      !entry.Find("kind", &v) || !v.StringEquals("hashedrekord") ||
      !entry.Find("apiVersion", &v) || !v.StringEquals("0.0.1") ||
      !GetObject(entry, "spec", &spec) || !GetObject(spec, "data", &data) ||
      !GetObject(data, "hash", &hash) || !hash.Find("algorithm", &v) ||
      !v.StringEquals("sha256") || !hash.Find("value", &v) ||
      !v.StringEquals(internal::HexEncode(digest.data(), digest.size()))) {
    return Fail(e, Error::kRekorEntry);
  }

  // 3. Under a counted key.
  if (!EntryUnderCountedKey(spec, digest, counted))
    return Fail(e, Error::kRekorSigner);

  // 4. Inclusion.
  if (!internal::VerifyInclusion(internal::LeafHash(body.data(), body.size()),
                                 leaf_index, tree_size, hashes, root_hash)) {
    return Fail(e, Error::kRekorInclusion);
  }

  // 5. Checkpoint.
  if (!internal::VerifyCheckpoint(checkpoint.data(), checkpoint.size(), logs,
                                  tree_size, root_hash)) {
    return Fail(e, Error::kRekorCheckpoint);
  }
  return true;
}

// --- §7.3 ----------------------------------------------------------------

bool Verify(const uint8_t* bundle, size_t len, const Inputs& in,
            Verified* out, Error* e) {
  // 1. Parse.
  JsonValue doc;
  if (!bundle || len > kMaxBundleSize ||
      !internal::ParseJson(bundle, len, &doc)) {
    return Fail(e, Error::kParse);
  }
  JsonValue v, roots, targets_env, release_env;
  if (!doc.Find("mediaType", &v) || !v.StringEquals(kBundleMediaType) ||
      !GetArray(doc, "root", &roots) || roots.Count() > 64 ||
      !GetObject(doc, "targets", &targets_env) ||
      !GetObject(doc, "release", &release_env)) {
    return Fail(e, Error::kSchema);
  }

  JsonValue trusted_doc;
  const Bytes& tr = in.trusted_root;
  if (!tr.data || tr.size > kMaxPayloadSize ||
      !internal::ParseJson(tr.data, tr.size, &trusted_doc)) {
    return Fail(e, Error::kParse);
  }
  {
    std::vector<uint8_t> canonical;
    internal::AppendCanonical(trusted_doc, &canonical);
    if (canonical.size() != tr.size ||
        memcmp(canonical.data(), tr.data, tr.size) != 0) {
      return Fail(e, Error::kNonCanonical);
    }
  }
  Root root;
  if (!CheckRoot(trusted_doc, &root, e))
    return false;
  std::vector<uint8_t> root_payload(tr.data, tr.data + tr.size);
  HolderHistory history;
  RecordHolders(nullptr, root, &history);  // one registry: cannot conflict

  // 2. Root chain.
  ArrayIterator rit(roots);
  while (rit.Next(&v)) {
    Envelope env;
    if (!OpenEnvelope(v, kTufType, &env, e))
      return false;
    Root next;
    if (!CheckRoot(env.doc, &next, e))
      return false;
    if (next.version <= root.version)
      continue;
    if (next.version != root.version + 1)
      return Fail(e, Error::kRootVersion);
    // 4. Both thresholds, each counted by the holders of its own root.
    Count by_old = CountSignatures(env, root.root, root.keys, root);
    Count by_new = CountSignatures(env, next.root, next.keys, next);
    if (by_old.holders < root.root.threshold ||
        by_new.holders < next.root.threshold) {
      return Fail(e, Error::kRootSignatures);
    }
    // 5. Holder rules. Once a root has a registry, every later root keeps one
    // (Appendix B.19).
    if (root.has_registry && !next.has_registry)
      return Fail(e, Error::kHolders);
    if (next.has_registry && (!CheckHolderRules(env, root, next) ||
                              !RecordHolders(&root, next, &history))) {
      return Fail(e, Error::kHolders);
    }
    // 6. The Rekor entry must be under a key counted against the old root: a
    // monitor watching the old keys must see the rotation.
    if (!CheckRekor(env.rekor, env.digest, by_old.points, root.logs, e))
      return false;
    root = std::move(next);
    root_payload = std::move(env.payload);
  }
  if (!(in.now < root.expires))
    return Fail(e, Error::kRootExpired);
  if (root.version < in.state.root_version)
    return Fail(e, Error::kRootRollback);

  // 3. Targets.
  Envelope tenv;
  if (!OpenEnvelope(targets_env, kTufType, &tenv, e))
    return false;
  Targets targets;
  if (!CheckTargets(tenv.doc, &targets, e))
    return false;
  // With a registry, every delegated key is under a non-rootOnly holder.
  if (root.has_registry) {
    for (const DelegatedRole& role : targets.roles) {
      for (const std::string& keyid : role.role.keyids) {
        const Holder* h = HolderOf(root, targets.keys.find(keyid)->second);
        if (!h || h->root_only)
          return Fail(e, Error::kSchema);
      }
    }
  }
  {
    Count c = CountSignatures(tenv, root.targets, root.keys, root);
    if (c.holders < root.targets.threshold)
      return Fail(e, Error::kTargetsSignatures);
    if (!CheckRekor(tenv.rekor, tenv.digest, c.points, root.logs, e))
      return false;
  }
  if (!(in.now < targets.expires))
    return Fail(e, Error::kTargetsExpired);
  if (targets.version < in.state.targets_version)
    return Fail(e, Error::kTargetsRollback);

  // 4. Release.
  Envelope renv;
  if (!OpenEnvelope(release_env, kReleaseType, &renv, e))
    return false;
  Statement statement;
  std::vector<uint8_t> custom;
  if (!internal::CheckStatement(renv.doc, &statement, &custom))
    return Fail(e, Error::kSchema);
  if (statement.product != in.product)
    return Fail(e, Error::kProduct);
  if (statement.channel != in.channel)
    return Fail(e, Error::kChannel);
  // Paths are unique across roles (checked above), so at most one matches.
  const DelegatedRole* delegation = nullptr;
  for (const DelegatedRole& role : targets.roles) {
    if (Contains(role.paths, statement.product))
      delegation = &role;
  }
  if (!delegation)
    return Fail(e, Error::kNoDelegation);
  {
    Count c = CountSignatures(renv, delegation->role, targets.keys, root);
    bool satisfied = c.holders >= delegation->role.threshold;
    // x-shipside-full-review: on a listed channel, a key id named by a
    // verifying signature must be marked x-shipside-review "full" (§3.1,
    // Appendix B.21); other key ids of the same point do not count.
    if (satisfied &&
        Contains(delegation->full_review_channels, statement.channel)) {
      bool full = false;
      for (const std::string& keyid : c.signed_keyids)
        full = full || Contains(targets.full_review_keyids, keyid);
      satisfied = full;
    }
    if (!satisfied)
      return Fail(e, Error::kReleaseSignatures);
    if (!CheckRekor(renv.rekor, renv.digest, c.points, root.logs, e))
      return false;
  }
  bool approved = false;
  for (const ApprovedBuilder& b : targets.builders) {
    approved = approved || (b.id == statement.builder.id &&
                            Contains(b.products, statement.product));
  }
  if (!approved)
    return Fail(e, Error::kBuilder);
  if (statement.sequence < in.state.floor)
    return Fail(e, Error::kFloor);

  // 5. Success.
  out->release_id = renv.digest;
  out->new_state.root_version = root.version;
  out->new_state.targets_version = targets.version;
  out->new_state.floor = std::max(in.state.floor, statement.floor);
  out->statement = std::move(statement);
  out->statement_payload = std::move(renv.payload);
  out->root_payload = std::move(root_payload);
  out->custom_canonical = std::move(custom);
  return true;
}

}  // namespace

const char* ErrorCode(Error error) {
  switch (error) {
    case Error::kParse:
      return "E_PARSE";
    case Error::kNonCanonical:
      return "E_NONCANONICAL";
    case Error::kSchema:
      return "E_SCHEMA";
    case Error::kKeyId:
      return "E_KEYID";
    case Error::kPayloadType:
      return "E_PAYLOAD_TYPE";
    case Error::kRootVersion:
      return "E_ROOT_VERSION";
    case Error::kRootSignatures:
      return "E_ROOT_SIGNATURES";
    case Error::kHolders:
      return "E_HOLDERS";
    case Error::kRootExpired:
      return "E_ROOT_EXPIRED";
    case Error::kRootRollback:
      return "E_ROOT_ROLLBACK";
    case Error::kTargetsSignatures:
      return "E_TARGETS_SIGNATURES";
    case Error::kTargetsExpired:
      return "E_TARGETS_EXPIRED";
    case Error::kTargetsRollback:
      return "E_TARGETS_ROLLBACK";
    case Error::kProduct:
      return "E_PRODUCT";
    case Error::kChannel:
      return "E_CHANNEL";
    case Error::kNoDelegation:
      return "E_NO_DELEGATION";
    case Error::kReleaseSignatures:
      return "E_RELEASE_SIGNATURES";
    case Error::kBuilder:
      return "E_BUILDER";
    case Error::kFloor:
      return "E_FLOOR";
    case Error::kRekorEntry:
      return "E_REKOR_ENTRY";
    case Error::kRekorSigner:
      return "E_REKOR_SIGNER";
    case Error::kRekorInclusion:
      return "E_REKOR_INCLUSION";
    case Error::kRekorCheckpoint:
      return "E_REKOR_CHECKPOINT";
    case Error::kArtifact:
      return "E_ARTIFACT";
  }
  return "E_UNKNOWN";
}

std::string HexDigest(const Digest& digest) {
  return internal::HexEncode(digest.data(), digest.size());
}

bool VerifyBundle(const uint8_t* bundle, size_t len, const Inputs& inputs,
                  Verified* out, Error* error) {
  Verified result;
  Error e = Error::kParse;
  if (!Verify(bundle, len, inputs, &result, &e)) {
    if (out)
      *out = Verified();
    if (error)
      *error = e;
    return false;
  }
  if (out)
    *out = std::move(result);
  return true;
}

bool GetNitroMeasurements(const uint8_t* custom_canonical, size_t len,
                          NitroMeasurements* out, Error* error) {
  JsonValue custom, nitro;
  std::string hex[3];
  const char* names[3] = {"pcr0", "pcr1", "pcr2"};
  bool ok = internal::ParseJson(custom_canonical, len, &custom) &&
            OnlyMembers(custom, {"nitro"}) && GetObject(custom, "nitro", &nitro) &&
            OnlyMembers(nitro, {"pcr0", "pcr1", "pcr2"});
  for (int i = 0; ok && i < 3; ++i)
    ok = GetString(nitro, names[i], &hex[i]) && internal::IsHexOfSize(hex[i], 48);
  NitroMeasurements m;
  ok = ok && internal::HexDecodeFixed(hex[0], m.pcr0.data(), 48) &&
       internal::HexDecodeFixed(hex[1], m.pcr1.data(), 48) &&
       internal::HexDecodeFixed(hex[2], m.pcr2.data(), 48);
  if (!ok) {
    if (error)
      *error = Error::kSchema;
    return false;
  }
  *out = m;
  return true;
}

bool GetNitroMeasurements(const Verified& verified, NitroMeasurements* out,
                          Error* error) {
  return GetNitroMeasurements(verified.custom_canonical.data(),
                              verified.custom_canonical.size(), out, error);
}

bool VerifyArtifactDigest(const Statement& statement, const std::string& name,
                          const Digest& sha256, uint64_t size, Error* error) {
  for (const Artifact& a : statement.artifacts) {
    if (a.name != name)
      continue;
    if (a.size == size && a.sha256 == sha256)
      return true;
    break;
  }
  if (error)
    *error = Error::kArtifact;
  return false;
}

bool VerifyArtifact(const Statement& statement, const std::string& name,
                    const uint8_t* data, size_t len, Error* error) {
  for (const Artifact& a : statement.artifacts) {
    if (a.name != name)
      continue;
    if (a.size == len && (len == 0 || data) &&
        internal::Sha256(data, len) == a.sha256) {
      return true;
    }
    break;
  }
  if (error)
    *error = Error::kArtifact;
  return false;
}

}  // namespace shipside
