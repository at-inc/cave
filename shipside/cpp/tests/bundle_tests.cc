// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// End-to-end tests: builds signed bundles (fresh keys, Rekor entries,
// single-leaf trees, signed checkpoints) and checks VerifyBundle's result
// and error codes. The shared vectors are the cross-language reference; these
// cover the same paths independently of them.

#include <string>
#include <vector>

#include "crypto.h"
#include "encoding.h"
#include "json.h"
#include "rekor.h"
#include "shipside/verify.h"
#include "test.h"
#include "test_keys.h"

namespace {

using shipside::Digest;
using shipside::Error;
using shipside_test::B64;
using shipside_test::Bytes;
using shipside_test::TestKey;

constexpr char kOrigin[] = "rekor.example - 1";
constexpr char kTuf[] = "application/vnd.tuf+json";
constexpr char kRelease[] = "application/vnd.shipside.release.v1+json";
constexpr char kBuilder[] =
    "github:example/shipside/.github/workflows/build.yml@"
    "0123456789abcdef0123456789abcdef01234567";
constexpr uint64_t kNow = 1800000000;  // 2027-01-15

std::string Hex(const uint8_t* p, size_t n) {
  return shipside::internal::HexEncode(p, n);
}

std::string Canonical(const std::string& json) {
  shipside::internal::JsonValue v;
  if (!shipside::internal::ParseJson(
          reinterpret_cast<const uint8_t*>(json.data()), json.size(), &v)) {
    return "";
  }
  std::vector<uint8_t> out;
  shipside::internal::AppendCanonical(v, &out);
  return std::string(out.begin(), out.end());
}

std::string KeyObject(const TestKey& k, const std::string& label = "",
                      const std::string& review = "") {
  std::string extra =
      label.empty() ? "" : ",\"x-shipside-hardware\":\"" + label + "\"";
  if (!review.empty())
    extra += ",\"x-shipside-review\":\"" + review + "\"";
  return "{\"keytype\":\"ecdsa\",\"keyval\":{\"public\":\"" +
         Hex(k.point().data(), 65) + "\"},\"scheme\":\"ecdsa-sha2-nistp256\"" +
         extra + "}";
}

std::string KeyId(const std::string& key_object) {
  std::string c = Canonical(key_object);
  Digest d = shipside::internal::Sha256(
      reinterpret_cast<const uint8_t*>(c.data()), c.size());
  return Hex(d.data(), 32);
}

Digest SigningDigest(const std::string& type, const std::string& payload) {
  std::string pae = "DSSEv1 " + std::to_string(type.size()) + " " + type +
                    " " + std::to_string(payload.size()) + " " + payload;
  return shipside::internal::Sha256(
      reinterpret_cast<const uint8_t*>(pae.data()), pae.size());
}

struct Signer {
  const TestKey* key;
  std::string keyid;
};

struct World {
  TestKey r1, r2, r3, p1, p2, log, stranger;
  std::string KeysJson(const std::vector<const TestKey*>& keys) const {
    std::string out = "{";
    for (size_t i = 0; i < keys.size(); ++i) {
      std::string obj = KeyObject(*keys[i]);
      out += (i ? "," : "") + std::string("\"") + KeyId(obj) + "\":" + obj;
    }
    return out + "}";
  }
  std::string IdList(const std::vector<const TestKey*>& keys) const {
    std::string out = "[";
    for (size_t i = 0; i < keys.size(); ++i)
      out += (i ? ",\"" : "\"") + KeyId(KeyObject(*keys[i])) + "\"";
    return out + "]";
  }
  std::string Root(uint64_t version, const std::vector<const TestKey*>& keys,
                   uint64_t threshold,
                   const std::string& expires = "2028-11-25T00:00:00Z",
                   const std::string& log_fields =
                       std::string("\"origin\":\"") + kOrigin + "\",") const {
    return Canonical(
        "{\"_type\":\"root\",\"spec_version\":\"1.0.31\",\"version\":" +
        std::to_string(version) + ",\"expires\":\"" + expires +
        "\",\"consistent_snapshot\":false,\"keys\":" + KeysJson(keys) +
        ",\"roles\":{\"root\":{\"keyids\":" + IdList(keys) +
        ",\"threshold\":" + std::to_string(threshold) +
        "},\"targets\":{\"keyids\":" + IdList(keys) + ",\"threshold\":" +
        std::to_string(threshold) +
        "}},\"x-shipside\":{\"logs\":[{" + log_fields +
        "\"public\":\"" + Hex(log.point().data(), 65) + "\"}]}}");
  }
  std::string Targets(uint64_t version, const std::string& builder,
                      const std::string& delegation_keys,
                      const std::string& delegation_ids,
                      const std::string& other_name = "other",
                      const std::string& other_paths = "[\"other\"]",
                      const std::string& cave_extra = "") const {
    return Canonical(
        "{\"_type\":\"targets\",\"spec_version\":\"1.0.31\",\"version\":" +
        std::to_string(version) +
        ",\"expires\":\"2027-11-25T00:00:00Z\",\"targets\":{},"
        "\"delegations\":{\"keys\":" +
        delegation_keys + ",\"roles\":[{\"name\":\"" + other_name +
        "\",\"keyids\":" + delegation_ids +
        ",\"threshold\":1,\"paths\":" + other_paths +
        ",\"terminating\":true},"
        "{\"name\":\"cave\",\"keyids\":" +
        delegation_ids +
        ",\"threshold\":2,\"paths\":[\"cave\"],\"terminating\":true" +
        cave_extra + "}]},"
        "\"x-shipside\":{\"builders\":[{\"id\":\"" +
        builder + "\",\"products\":[\"cave\"],\"kind\":\"github-actions\"}]}}");
  }
};

std::string Statement(uint64_t sequence, uint64_t floor) {
  return Canonical(
      "{\"_type\":\"shipside/release/v1\",\"product\":\"cave\",\"channel\":"
      "\"production\",\"version\":\"1.4.0\",\"sequence\":" +
      std::to_string(sequence) + ",\"floor\":" + std::to_string(floor) +
      ",\"artifacts\":[{\"name\":\"cave.eif\",\"sha256\":\"" +
      std::string(64, 'a') +
      "\",\"size\":3}],\"source\":{\"repository\":\"https://example.com/"
      "cave\",\"commit\":\"" +
      std::string(40, 'b') +
      "\",\"previousCommit\":\"\",\"ref\":\"refs/tags/v1.4.0\"},"
      "\"builder\":{\"id\":\"" +
      std::string(kBuilder) +
      "\",\"provenance\":[]},\"predecessors\":[],\"custom\":{\"z\":1,"
      "\"a\":[true]}}");
}

struct RekorOptions {
  const TestKey* entry_key = nullptr;  // default: first signer
  bool wrong_digest = false;
  bool bad_checkpoint = false;
  bool bad_inclusion = false;
  std::string origin = kOrigin;
  std::string name = "rekor.example";
};

std::string Rekor(const World& w, const Digest& digest, const TestKey& signer,
                  const RekorOptions& opt) {
  const TestKey& entry_key = opt.entry_key ? *opt.entry_key : signer;
  Digest recorded = digest;
  if (opt.wrong_digest)
    recorded[0] ^= 1;
  std::vector<uint8_t> sig = entry_key.Sign(digest);
  std::string body =
      "{\"apiVersion\":\"0.0.1\",\"kind\":\"hashedrekord\",\"spec\":{"
      "\"data\":{\"hash\":{\"algorithm\":\"sha256\",\"value\":\"" +
      Hex(recorded.data(), 32) + "\"}},\"signature\":{\"content\":\"" +
      B64(sig) + "\",\"publicKey\":{\"content\":\"" + B64(entry_key.Pem()) +
      "\"}}}}";
  std::vector<uint8_t> body_bytes = Bytes(body);
  Digest root = shipside::internal::LeafHash(body_bytes.data(),
                                             body_bytes.size());
  std::string text = opt.origin + "\n1\n" +
                     B64(std::vector<uint8_t>(root.begin(), root.end())) +
                     "\n";
  shipside::internal::TrustedLog log;
  log.key = w.log.point();
  shipside::internal::ComputeKeyHint(&log);
  std::string signed_text = opt.bad_checkpoint ? text + "x\n" : text;
  std::vector<uint8_t> blob(log.key_hint.begin(), log.key_hint.end());
  std::vector<uint8_t> note_sig = w.log.Sign(shipside::internal::Sha256(
      reinterpret_cast<const uint8_t*>(signed_text.data()),
      signed_text.size()));
  blob.insert(blob.end(), note_sig.begin(), note_sig.end());
  std::string note =
      text + "\n\xE2\x80\x94 " + opt.name + " " + B64(blob) + "\n";
  if (opt.bad_inclusion)
    root[3] ^= 1;
  return "{\"logIndex\":7,\"leafIndex\":0,\"treeSize\":1,\"rootHash\":\"" +
         Hex(root.data(), 32) + "\",\"hashes\":[],\"body\":\"" + B64(body) +
         "\",\"checkpoint\":\"" + B64(note) + "\"}";
}

std::string Envelope(const World& w, const std::string& type,
                     const std::string& payload,
                     const std::vector<Signer>& signers,
                     const RekorOptions& opt = RekorOptions()) {
  Digest d = SigningDigest(type, payload);
  std::string sigs = "[";
  for (size_t i = 0; i < signers.size(); ++i) {
    sigs += (i ? "," : "") + std::string("{\"keyid\":\"") + signers[i].keyid +
            "\",\"sig\":\"" + B64(signers[i].key->Sign(d)) + "\"}";
  }
  sigs += "]";
  return "{\"payloadType\":\"" + type + "\",\"payload\":\"" + B64(payload) +
         "\",\"signatures\":" + sigs +
         ",\"rekor\":" + Rekor(w, d, *signers[0].key, opt) + "}";
}

Signer S(const TestKey& k) {
  return {&k, KeyId(KeyObject(k))};
}

struct Case {
  std::string roots = "[]";
  std::string targets;
  std::string release;
};

bool Run(const World& w, const std::string& trusted, const Case& c,
         shipside::Inputs in, shipside::Verified* out, Error* e) {
  std::string bundle =
      "{\"mediaType\":\"application/vnd.shipside.bundle.v1+json\",\"root\":" +
      c.roots + ",\"targets\":" + c.targets + ",\"release\":" + c.release +
      ",\"attachments\":{}}";
  in.trusted_root.data = reinterpret_cast<const uint8_t*>(trusted.data());
  in.trusted_root.size = trusted.size();
  (void)w;
  return shipside::VerifyBundle(
      reinterpret_cast<const uint8_t*>(bundle.data()), bundle.size(), in, out,
      e);
}

Error Code(const World& w, const std::string& trusted, const Case& c,
           const shipside::Inputs& in) {
  shipside::Verified out;
  Error e = Error::kArtifact;
  if (Run(w, trusted, c, in, &out, &e))
    return Error::kArtifact;  // sentinel: unexpectedly accepted
  return e;
}

// --- Holders (FORMAT.md §3.1, §7.3 steps 2.4-2.5, 3, 4.3) --------------

std::string Id(const TestKey& k) {
  return KeyId(KeyObject(k));
}

std::string Ids(const std::vector<const TestKey*>& keys) {
  std::string out = "[";
  for (size_t i = 0; i < keys.size(); ++i)
    out += (i ? ",\"" : "\"") + Id(*keys[i]) + "\"";
  return out + "]";
}

// A registry member: holder id, its key ids, extra members.
struct H {
  std::string id;
  std::vector<std::string> keyids;
  std::string extra;
};

H Hd(const std::string& id, const std::vector<const TestKey*>& keys,
     const std::string& extra = "") {
  H h{id, {}, extra};
  for (const TestKey* k : keys)
    h.keyids.push_back(Id(*k));
  return h;
}

std::string Registry(const std::vector<H>& hs) {
  std::string out = "{";
  for (size_t i = 0; i < hs.size(); ++i) {
    out += (i ? ",\"" : "\"") + hs[i].id + "\":{\"keys\":[";
    for (size_t j = 0; j < hs[i].keyids.size(); ++j)
      out += (j ? ",\"" : "\"") + hs[i].keyids[j] + "\"";
    out += "]" + hs[i].extra + "}";
  }
  return out + "}";
}

std::string RegRoot(const World& w, uint64_t version, const std::string& keys,
                    const std::vector<const TestKey*>& root_role,
                    const std::vector<const TestKey*>& targets_role,
                    const std::string& registry) {
  return Canonical(
      "{\"_type\":\"root\",\"version\":" + std::to_string(version) +
      ",\"expires\":\"2028-11-25T00:00:00Z\",\"keys\":" + keys +
      ",\"roles\":{\"root\":{\"keyids\":" + Ids(root_role) +
      ",\"threshold\":2},\"targets\":{\"keyids\":" + Ids(targets_role) +
      ",\"threshold\":2}},\"x-shipside\":{" +
      (registry.empty() ? "" : "\"holders\":" + registry + ",") +
      "\"logs\":[{\"origin\":\"" + kOrigin + "\",\"public\":\"" +
      Hex(w.log.point().data(), 65) + "\"}]}}");
}

void RunHolderTests(const World& w, const shipside::Inputs& in,
                    const std::string& statement) {
  TestKey r4, n1;
  shipside::Verified out;
  Error e = Error::kArtifact;
  const std::vector<const TestKey*> all = {&w.r1, &w.r2, &w.r3,
                                           &r4,   &w.p1, &w.p2};
  const std::vector<const TestKey*> role = {&w.r1, &w.r2, &w.r3, &r4};
  const std::vector<H> holders = {
      Hd("alice", {&w.r1, &r4}), Hd("bob", {&w.r2}), Hd("carol", {&w.r3}),
      Hd("dp1", {&w.p1}), Hd("dp2", {&w.p2})};
  const std::string h1 =
      RegRoot(w, 1, w.KeysJson(all), role, role, Registry(holders));
  CHECK(!h1.empty());
  const std::string dkeys = w.KeysJson({&w.p1, &w.p2});
  const std::string dids = Ids({&w.p1, &w.p2});
  const std::string targets = w.Targets(3, kBuilder, dkeys, dids);
  Case base;
  base.targets = Envelope(w, kTuf, targets, {S(w.r1), S(w.r2)});
  base.release = Envelope(w, kRelease, statement, {S(w.p1), S(w.p2)});
  CHECK(Run(w, h1, base, in, &out, &e));

  // Two keys of one holder count once.
  {
    Case c = base;
    c.targets = Envelope(w, kTuf, targets, {S(w.r1), S(r4)});
    CHECK(Code(w, h1, c, in) == Error::kTargetsSignatures);
    c.targets = Envelope(w, kTuf, targets, {S(r4), S(w.r3)});
    CHECK(Run(w, h1, c, in, &out, &e));
    // Delegated keys under one holder count once.
    std::vector<H> one = {Hd("alice", {&w.r1, &r4}), Hd("bob", {&w.r2}),
                          Hd("carol", {&w.r3}), Hd("dp", {&w.p1, &w.p2})};
    std::string root = RegRoot(w, 1, w.KeysJson(all), role, role,
                               Registry(one));
    CHECK(Code(w, root, base, in) == Error::kReleaseSignatures);
  }

  // Registry schema in the trusted root.
  {
    auto with = [&](const std::vector<H>& hs) {
      return Code(w, RegRoot(w, 1, w.KeysJson(all), role, role, Registry(hs)),
                  base, in);
    };
    std::vector<H> hs = holders;
    hs[1] = Hd("bob", {&w.r2, &r4});  // r4 under alice and bob
    CHECK(with(hs) == Error::kSchema);
    hs = holders;
    hs.erase(hs.begin() + 2);  // r3 under no holder
    CHECK(with(hs) == Error::kSchema);
    hs = holders;
    hs[0] = Hd("alice", {&w.r1, &r4, &w.r2});  // three key ids
    CHECK(with(hs) == Error::kSchema);
    hs = holders;
    hs[1].keyids.push_back(std::string(64, 'f'));  // absent key id
    CHECK(with(hs) == Error::kSchema);
    hs = holders;
    hs[1].keyids.push_back(hs[1].keyids[0]);  // key id twice in one holder
    CHECK(with(hs) == Error::kSchema);
    hs = holders;
    hs[2].extra = ",\"recovery\":\"yes\"";
    CHECK(with(hs) == Error::kSchema);
    hs = holders;
    hs[2].extra = ",\"rootOnly\":false,\"recovery\":false";
    CHECK(with(hs) == Error::kArtifact);  // accepted: false is absent
    hs = holders;
    hs[1].id = "Bob";  // not an id
    CHECK(with(hs) == Error::kSchema);
    hs = holders;
    hs[1].keyids.clear();  // zero keys
    CHECK(with(hs) == Error::kSchema);
    hs = holders;
    hs[2].extra = ",\"rootOnly\":1";
    CHECK(with(hs) == Error::kSchema);
    hs = holders;
    hs[2].extra = ",\"rootOnly\":true";  // r3 is also in roles.targets
    CHECK(with(hs) == Error::kSchema);
    hs[2].extra = ",\"rootOnly\":true,\"note\":\"break-glass\"";
    std::string root_only = RegRoot(w, 1, w.KeysJson(all), role,
                                    {&w.r1, &w.r2, &r4}, Registry(hs));
    CHECK(Run(w, root_only, base, in, &out, &e));
    // B.17: key id mismatch before registry errors.
    hs = holders;
    hs[1].keyids.push_back(std::string(64, 'f'));
    std::string keys = w.KeysJson(all);
    keys.replace(keys.find(Id(w.p2)), 64, std::string(64, 'e'));
    CHECK(Code(w, RegRoot(w, 1, keys, role, role, Registry(hs)), base, in) ==
          Error::kKeyId);
  }

  // Delegated keys must be under a non-rootOnly holder of the root.
  {
    std::vector<const TestKey*> no_p1 = {&w.r1, &w.r2, &w.r3, &r4, &w.p2};
    std::vector<H> hs = holders;
    hs.erase(hs.begin() + 3);
    std::string root = RegRoot(w, 1, w.KeysJson(no_p1), role, role,
                               Registry(hs));
    CHECK(Code(w, root, base, in) == Error::kSchema);
    hs = holders;
    hs[3].extra = ",\"rootOnly\":true";
    root = RegRoot(w, 1, w.KeysJson(all), role, role, Registry(hs));
    CHECK(Code(w, root, base, in) == Error::kSchema);
    // A legacy root does not require holders for delegated keys.
    CHECK(Run(w, RegRoot(w, 1, w.KeysJson(all), role, role, ""), base, in,
              &out, &e));
  }

  // x-shipside-full-review.
  {
    std::string full = KeyObject(w.p1, "", "full");
    std::string p2 = KeyObject(w.p2);
    std::string fkeys = "{\"" + KeyId(full) + "\":" + full + ",\"" +
                        KeyId(p2) + "\":" + p2 + "}";
    std::string fids = "[\"" + KeyId(full) + "\",\"" + KeyId(p2) + "\"]";
    const std::string listed = ",\"x-shipside-full-review\":[\"production\"]";
    Case c = base;
    c.targets = Envelope(
        w, kTuf, w.Targets(3, kBuilder, fkeys, fids, "other", "[\"o\"]", listed),
        {S(w.r1), S(w.r2)});
    c.release = Envelope(w, kRelease, statement,
                         {{&w.p1, KeyId(full)}, S(w.p2)});
    CHECK(Run(w, h1, c, in, &out, &e));  // holder resolved by point
    c.targets = Envelope(
        w, kTuf, w.Targets(3, kBuilder, dkeys, dids, "other", "[\"o\"]", listed),
        {S(w.r1), S(w.r2)});
    c.release = base.release;
    CHECK(Code(w, h1, c, in) == Error::kReleaseSignatures);
    c.targets = Envelope(
        w, kTuf,
        w.Targets(3, kBuilder, dkeys, dids, "other", "[\"o\"]",
                  ",\"x-shipside-full-review\":[\"staging\"]"),
        {S(w.r1), S(w.r2)});
    CHECK(Run(w, h1, c, in, &out, &e));
    c.targets = Envelope(
        w, kTuf,
        w.Targets(3, kBuilder, dkeys, dids, "other", "[\"o\"]",
                  ",\"x-shipside-full-review\":\"production\""),
        {S(w.r1), S(w.r2)});
    CHECK(Code(w, h1, c, in) == Error::kSchema);
    std::string seventeen = ",\"x-shipside-full-review\":[";
    for (int i = 0; i < 17; ++i)
      seventeen += (i ? ",\"c" : "\"c") + std::to_string(i) + "\"";
    seventeen += "]";
    c.targets = Envelope(
        w, kTuf,
        w.Targets(3, kBuilder, dkeys, dids, "other", "[\"o\"]", seventeen),
        {S(w.r1), S(w.r2)});
    CHECK(Code(w, h1, c, in) == Error::kSchema);
    // x-shipside-review other than "full" (Appendix B.18).
    std::string partial = KeyObject(w.p1, "", "partial");
    std::string pkeys = "{\"" + KeyId(partial) + "\":" + partial + ",\"" +
                        KeyId(p2) + "\":" + p2 + "}";
    std::string pids = "[\"" + KeyId(partial) + "\",\"" + KeyId(p2) + "\"]";
    c.targets = Envelope(w, kTuf, w.Targets(3, kBuilder, pkeys, pids),
                         {S(w.r1), S(w.r2)});
    CHECK(Code(w, h1, c, in) == Error::kSchema);
    // B.21: p1 under a "full" id and a plain id; only the id the verifying
    // signature names decides.
    std::string plain = KeyObject(w.p1, "dev");
    std::string bkeys = "{\"" + KeyId(full) + "\":" + full + ",\"" +
                        KeyId(plain) + "\":" + plain + ",\"" + KeyId(p2) +
                        "\":" + p2 + "}";
    std::string bids = "[\"" + KeyId(full) + "\",\"" + KeyId(plain) + "\",\"" +
                       KeyId(p2) + "\"]";
    c.targets = Envelope(
        w, kTuf, w.Targets(3, kBuilder, bkeys, bids, "other", "[\"o\"]", listed),
        {S(w.r1), S(w.r2)});
    c.release = Envelope(w, kRelease, statement,
                         {{&w.p1, KeyId(plain)}, S(w.p2)});
    CHECK(Code(w, h1, c, in) == Error::kReleaseSignatures);
    c.release = Envelope(w, kRelease, statement,
                         {{&w.p1, KeyId(full)}, S(w.p2)});
    CHECK(Run(w, h1, c, in, &out, &e));
  }

  // B.20: a rootOnly holder stays rootOnly in later roots.
  {
    std::vector<H> hs = holders;
    hs[2].extra = ",\"rootOnly\":true";
    const std::vector<const TestKey*> no_r3 = {&w.r1, &w.r2, &r4};
    std::string ro1 = RegRoot(w, 1, w.KeysJson(all), role, no_r3, Registry(hs));
    Case c = base;
    auto step = [&](const std::vector<H>& next_hs,
                    const std::vector<const TestKey*>& targets_role) {
      std::string ro2 = RegRoot(w, 2, w.KeysJson(all), role, targets_role,
                                Registry(next_hs));
      c.roots = "[" + Envelope(w, kTuf, ro2, {S(w.r1), S(w.r2)}) + "]";
      return Code(w, ro1, c, in);
    };
    CHECK(Run(w, ro1, base, in, &out, &e));
    CHECK(step(hs, no_r3) == Error::kArtifact);  // still rootOnly: accepted
    std::vector<H> dropped = hs;
    dropped[2].extra = "";
    CHECK(step(dropped, no_r3) == Error::kHolders);
    dropped[2].extra = ",\"rootOnly\":false";
    CHECK(step(dropped, no_r3) == Error::kHolders);
    // A rootOnly key in a delegated role is E_SCHEMA (step 3).
    std::string d3 = w.Targets(3, kBuilder, w.KeysJson({&w.p1, &w.r3}),
                               Ids({&w.p1, &w.r3}));
    Case t = base;
    t.targets = Envelope(w, kTuf, d3, {S(w.r1), S(w.r2)});
    CHECK(Code(w, ro1, t, in) == Error::kSchema);
  }

  // Rotation holder rules (step 2.5), from h1.
  auto rotate = [&](const std::string& trusted,
                    const std::vector<const TestKey*>& keys2,
                    const std::vector<const TestKey*>& role2,
                    const std::vector<H>& hs, const std::vector<Signer>& sigs) {
    Case c = base;
    std::string next = RegRoot(w, 2, w.KeysJson(keys2), role2, role2,
                               hs.empty() ? "" : Registry(hs));
    c.roots = "[" + Envelope(w, kTuf, next, sigs) + "]";
    std::vector<const TestKey*> t2;
    c.targets = Envelope(w, kTuf, targets, {S(w.r1), S(w.r3)});
    shipside::Verified o;
    Error err = Error::kArtifact;
    return Run(w, trusted, c, in, &o, &err) ? Error::kArtifact : err;
  };
  const Error kOk = Error::kArtifact;  // sentinel for "accepted"
  std::vector<const TestKey*> all_n = all;
  all_n.push_back(&n1);
  std::vector<const TestKey*> role_n = role;
  role_n.push_back(&n1);
  {
    std::vector<H> hs = holders;
    hs[1] = Hd("bob", {&w.r2, &n1});
    // Consent (r2) and proof of possession (n1).
    CHECK(rotate(h1, all_n, role_n, hs, {S(w.r1), S(w.r2), S(n1)}) == kOk);
    // No proof of possession.
    CHECK(rotate(h1, all_n, role_n, hs, {S(w.r1), S(w.r2)}) ==
          Error::kHolders);
    // No consent from bob.
    CHECK(rotate(h1, all_n, role_n, hs, {S(w.r1), S(w.r3), S(n1)}) ==
          Error::kHolders);
    // Recovery marker without disjoint key sets.
    hs[1].extra = ",\"recovery\":true";
    CHECK(rotate(h1, all_n, role_n, hs, {S(w.r1), S(w.r3), S(n1)}) ==
          Error::kHolders);
    // Recovery: bob's keys all replaced.
    std::vector<const TestKey*> keys_r = {&w.r1, &w.r3, &r4,
                                          &w.p1, &w.p2, &n1};
    std::vector<const TestKey*> role_r = {&w.r1, &w.r3, &r4, &n1};
    hs[1] = Hd("bob", {&n1}, ",\"recovery\":true");
    CHECK(rotate(h1, keys_r, role_r, hs, {S(w.r1), S(w.r3), S(n1)}) == kOk);
    hs[1].extra = "";
    CHECK(rotate(h1, keys_r, role_r, hs, {S(w.r1), S(w.r3), S(n1)}) ==
          Error::kHolders);
  }
  {
    // A key moves from alice to carol.
    std::vector<H> hs = holders;
    hs[0] = Hd("alice", {&w.r1});
    hs[2] = Hd("carol", {&w.r3, &r4});
    CHECK(rotate(h1, all, role, hs, {S(w.r1), S(w.r2), S(w.r3), S(r4)}) ==
          Error::kHolders);
    // A holder that only loses a key needs no consent.
    hs = holders;
    hs[0] = Hd("alice", {&w.r1});
    std::vector<const TestKey*> keys_l = {&w.r1, &w.r2, &w.r3, &w.p1, &w.p2};
    std::vector<const TestKey*> role_l = {&w.r1, &w.r2, &w.r3};
    CHECK(rotate(h1, keys_l, role_l, hs, {S(w.r2), S(w.r3)}) == kOk);
    // A new holder needs only proof of possession.
    hs = holders;
    hs.push_back(Hd("dave", {&n1}));
    CHECK(rotate(h1, all_n, role_n, hs, {S(w.r2), S(w.r3), S(n1)}) == kOk);
    CHECK(rotate(h1, all_n, role_n, hs, {S(w.r2), S(w.r3)}) ==
          Error::kHolders);
    // Dropping the registry is E_HOLDERS (Appendix B.19).
    CHECK(rotate(h1, all, role, {}, {S(w.r1), S(w.r2)}) == Error::kHolders);
  }
  {
    // Legacy root -> first root with holders: a naming of the existing
    // signers. Every legacy point stays, signs, and is in its own holder;
    // new points prove possession.
    std::string legacy = w.Root(1, {&w.r1, &w.r2, &w.r3}, 2);
    std::vector<const TestKey*> keys_f = {&w.r1, &w.r2, &w.r3, &w.p1, &w.p2};
    std::vector<const TestKey*> role_f = {&w.r1, &w.r2, &w.r3};
    std::vector<H> hs = {Hd("alice", {&w.r1}), Hd("bob", {&w.r2}),
                         Hd("carol", {&w.r3}), Hd("dp1", {&w.p1}),
                         Hd("dp2", {&w.p2})};
    const std::vector<Signer> all_sign = {S(w.r1), S(w.r2), S(w.r3), S(w.p1),
                                          S(w.p2)};
    CHECK(rotate(legacy, keys_f, role_f, hs, all_sign) == kOk);
    // A legacy point that does not sign.
    CHECK(rotate(legacy, keys_f, role_f, hs,
                 {S(w.r1), S(w.r2), S(w.p1), S(w.p2)}) == Error::kHolders);
    // No proof of possession for the new points.
    CHECK(rotate(legacy, keys_f, role_f, hs, {S(w.r1), S(w.r2), S(w.r3)}) ==
          Error::kHolders);
    // A legacy point dropped.
    {
      std::vector<const TestKey*> keys_d = {&w.r1, &w.r2, &w.p1, &w.p2};
      std::vector<const TestKey*> role_d = {&w.r1, &w.r2};
      std::vector<H> hd = {Hd("alice", {&w.r1}), Hd("bob", {&w.r2}),
                           Hd("dp1", {&w.p1}), Hd("dp2", {&w.p2})};
      CHECK(rotate(legacy, keys_d, role_d, hd, all_sign) == Error::kHolders);
    }
    // Two legacy points merged into one holder. Two holders still meet the
    // new threshold, so the holder rule decides.
    {
      std::vector<H> hm = {Hd("alice", {&w.r1, &w.r2}), Hd("carol", {&w.r3}),
                           Hd("dp1", {&w.p1}), Hd("dp2", {&w.p2})};
      CHECK(rotate(legacy, keys_f, role_f, hm, all_sign) == Error::kHolders);
      // With only r1 and r2 the new threshold already fails (step 2.4).
      std::vector<H> hm2 = {Hd("alice", {&w.r1, &w.r2}), Hd("carol", {&w.r3}),
                            Hd("dp1", {&w.p1}), Hd("dp2", {&w.p2})};
      CHECK(rotate(legacy, keys_f, role_f, hm2,
                   {S(w.r1), S(w.r2), S(w.p1), S(w.p2)}) ==
            Error::kRootSignatures);
    }
    // A legacy key grouped with a new one; recovery does not apply.
    std::vector<const TestKey*> keys_g = {&w.r1, &w.r2, &w.r3, &n1,
                                          &w.p1, &w.p2};
    std::vector<H> grouped = {Hd("alice", {&w.r1}), Hd("bob", {&w.r2}),
                              Hd("carol", {&w.r3, &n1}), Hd("dp1", {&w.p1}),
                              Hd("dp2", {&w.p2})};
    CHECK(rotate(legacy, keys_g, role_f, grouped,
                 {S(w.r1), S(w.r2), S(w.r3), S(n1), S(w.p1), S(w.p2)}) ==
          kOk);
    grouped[2].extra = ",\"recovery\":true";
    CHECK(rotate(legacy, keys_g, role_f, grouped,
                 {S(w.r1), S(w.r2), S(n1), S(w.p1), S(w.p2)}) ==
          Error::kHolders);
    // A holder made only of new points is a new signer.
    grouped[2] = Hd("carol", {&w.r3});
    grouped.push_back(Hd("dave", {&n1}));
    CHECK(rotate(legacy, keys_g, role_f, grouped,
                 {S(w.r1), S(w.r2), S(w.r3), S(n1), S(w.p1), S(w.p2)}) ==
          kOk);
  }
  // No renames, fresh recovery marker, history (from h1).
  {
    std::vector<const TestKey*> keys_n = {&w.r1, &w.r3, &r4, &n1,
                                          &w.p1, &w.p2};
    std::vector<const TestKey*> role_n2 = {&w.r1, &w.r3, &r4, &n1};
    // Remove bob and add dave in one version.
    std::vector<H> renamed = {Hd("alice", {&w.r1, &r4}), Hd("carol", {&w.r3}),
                              Hd("dave", {&n1}), Hd("dp1", {&w.p1}),
                              Hd("dp2", {&w.p2})};
    CHECK(rotate(h1, keys_n, role_n2, renamed, {S(w.r1), S(w.r3), S(n1)}) ==
          Error::kHolders);
    // Removing bob alone is fine.
    std::vector<const TestKey*> keys_b = {&w.r1, &w.r3, &r4, &w.p1, &w.p2};
    std::vector<const TestKey*> role_b = {&w.r1, &w.r3, &r4};
    std::vector<H> no_bob = {Hd("alice", {&w.r1, &r4}), Hd("carol", {&w.r3}),
                             Hd("dp1", {&w.p1}), Hd("dp2", {&w.p2})};
    CHECK(rotate(h1, keys_b, role_b, no_bob, {S(w.r1), S(w.r3)}) == kOk);

    // A recovery marker already set in R does not excuse consent again.
    std::vector<H> marked = holders;
    marked[1].extra = ",\"recovery\":true";
    std::string h1r =
        RegRoot(w, 1, w.KeysJson(all), role, role, Registry(marked));
    std::vector<const TestKey*> keys_r = {&w.r1, &w.r3, &r4,
                                          &w.p1, &w.p2, &n1};
    std::vector<const TestKey*> role_r = {&w.r1, &w.r3, &r4, &n1};
    std::vector<H> again = holders;
    again[1] = Hd("bob", {&n1}, ",\"recovery\":true");
    CHECK(rotate(h1r, keys_r, role_r, again, {S(w.r1), S(w.r3), S(n1)}) ==
          Error::kHolders);
    CHECK(rotate(h1, keys_r, role_r, again, {S(w.r1), S(w.r3), S(n1)}) == kOk);

    // History: r4 leaves alice in v2 and comes back under carol in v3.
    std::vector<H> v2h = holders;
    v2h[0] = Hd("alice", {&w.r1});
    std::vector<const TestKey*> keys_v2 = {&w.r1, &w.r2, &w.r3, &w.p1, &w.p2};
    std::vector<const TestKey*> role_v2 = {&w.r1, &w.r2, &w.r3};
    std::string v2 = RegRoot(w, 2, w.KeysJson(keys_v2), role_v2, role_v2,
                             Registry(v2h));
    auto third = [&](const std::vector<H>& v3h) {
      std::string v3 =
          RegRoot(w, 3, w.KeysJson(all), role, role, Registry(v3h));
      Case c = base;
      c.roots = "[" + Envelope(w, kTuf, v2, {S(w.r2), S(w.r3)}) + "," +
                Envelope(w, kTuf, v3, {S(w.r1), S(w.r2), S(w.r3), S(r4)}) +
                "]";
      c.targets = Envelope(w, kTuf, targets, {S(w.r1), S(w.r3)});
      return Code(w, h1, c, in);
    };
    std::vector<H> v3_carol = v2h;
    v3_carol[2] = Hd("carol", {&w.r3, &r4});
    CHECK(third(v3_carol) == Error::kHolders);
    std::vector<H> v3_alice = v2h;
    v3_alice[0] = Hd("alice", {&w.r1, &r4});
    CHECK(third(v3_alice) == kOk);

    // A holder id once removed never reappears: bob leaves in v2 and a
    // "bob" comes back in v3 with a new key.
    std::vector<const TestKey*> keys_v3 = {&w.r1, &w.r3, &r4, &n1,
                                           &w.p1, &w.p2};
    std::vector<const TestKey*> role_v3 = {&w.r1, &w.r3, &r4, &n1};
    std::string nb2 = RegRoot(w, 2, w.KeysJson(keys_b), role_b, role_b,
                              Registry(no_bob));
    auto readd = [&](const std::string& id) {
      std::vector<H> v3h = no_bob;
      v3h.push_back(Hd(id, {&n1}));
      std::string v3 = RegRoot(w, 3, w.KeysJson(keys_v3), role_v3, role_v3,
                               Registry(v3h));
      Case c = base;
      c.roots = "[" + Envelope(w, kTuf, nb2, {S(w.r1), S(w.r3)}) + "," +
                Envelope(w, kTuf, v3, {S(w.r1), S(w.r3), S(n1)}) + "]";
      c.targets = Envelope(w, kTuf, targets, {S(w.r1), S(w.r3)});
      return Code(w, h1, c, in);
    };
    CHECK(readd("bob") == Error::kHolders);
    CHECK(readd("bob-2") == kOk);

    // Consent by a point the new root removes: alice replaces r4 with n1,
    // and only r4 signs for alice.
    std::vector<const TestKey*> keys_c = {&w.r1, &w.r2, &w.r3, &n1,
                                          &w.p1, &w.p2};
    std::vector<const TestKey*> role_c = {&w.r1, &w.r2, &w.r3, &n1};
    std::vector<H> swap = holders;
    swap[0] = Hd("alice", {&w.r1, &n1});
    CHECK(rotate(h1, keys_c, role_c, swap, {S(r4), S(w.r2), S(n1)}) == kOk);
    CHECK(rotate(h1, keys_c, role_c, swap, {S(w.r3), S(w.r2), S(n1)}) ==
          Error::kHolders);
  }
  CHECK(std::string(shipside::ErrorCode(Error::kHolders)) == "E_HOLDERS");
}

}  // namespace

void RunBundleTests() {
  World w;
  const std::vector<const TestKey*> root_keys = {&w.r1, &w.r2, &w.r3};
  const std::string root1 = w.Root(1, root_keys, 2);
  const std::string dkeys = w.KeysJson({&w.p1, &w.p2});
  const std::string dids = w.IdList({&w.p1, &w.p2});
  const std::string targets = w.Targets(3, kBuilder, dkeys, dids);
  const std::string statement = Statement(17, 12);

  shipside::Inputs in;
  in.now = kNow;
  in.product = "cave";
  in.channel = "production";

  Case base;
  base.targets = Envelope(w, kTuf, targets, {S(w.r1), S(w.r3)});
  base.release = Envelope(w, kRelease, statement, {S(w.p2), S(w.p1)});

  // Success.
  shipside::Verified out;
  Error e = Error::kArtifact;
  CHECK(Run(w, root1, base, in, &out, &e));
  CHECK(out.release_id == SigningDigest(kRelease, statement));
  CHECK(out.statement.sequence == 17 && out.statement.floor == 12);
  CHECK(out.statement.product == "cave" &&
        out.statement.builder.id == kBuilder);
  CHECK(out.new_state.root_version == 1 && out.new_state.targets_version == 3 &&
        out.new_state.floor == 12);
  CHECK(std::string(out.custom_canonical.begin(), out.custom_canonical.end()) ==
        "{\"a\":[true],\"z\":1}");
  CHECK(std::string(out.root_payload.begin(), out.root_payload.end()) == root1);
  CHECK(std::string(out.statement_payload.begin(),
                    out.statement_payload.end()) == statement);
  const uint8_t artifact[3] = {1, 2, 3};
  CHECK(!shipside::VerifyArtifact(out.statement, "cave.eif", artifact, 3, &e) &&
        e == Error::kArtifact);

  // State checks.
  shipside::Inputs st = in;
  st.state.floor = 18;
  CHECK(Code(w, root1, base, st) == Error::kFloor);
  st.state.floor = 17;
  CHECK(Run(w, root1, base, st, &out, &e) && out.new_state.floor == 17);
  st = in;
  st.state.root_version = 2;
  CHECK(Code(w, root1, base, st) == Error::kRootRollback);
  st = in;
  st.state.targets_version = 4;
  CHECK(Code(w, root1, base, st) == Error::kTargetsRollback);
  st = in;
  st.now = 1858723200;  // root expiry instant: now < expires fails
  CHECK(Code(w, root1, base, st) == Error::kRootExpired);
  st = in;
  st.now = 1827360000;  // 2027-11-28: targets expired, root valid
  CHECK(Code(w, root1, base, st) == Error::kTargetsExpired);
  st = in;
  st.product = "other";
  CHECK(Code(w, root1, base, st) == Error::kProduct);
  st = in;
  st.channel = "staging";
  CHECK(Code(w, root1, base, st) == Error::kChannel);

  // Trusted root problems.
  CHECK(Code(w, root1 + " ", base, in) == Error::kNonCanonical);
  CHECK(Code(w, "{", base, in) == Error::kParse);
  CHECK(Code(w, Canonical("{\"_type\":\"root\"}"), base, in) == Error::kSchema);

  // Thresholds count distinct points: one key under two ids counts once.
  {
    std::string obj = KeyObject(w.p1);
    std::string labelled = KeyObject(w.p1, "dev");
    std::string keys2 = "{\"" + KeyId(obj) + "\":" + obj + ",\"" +
                        KeyId(labelled) + "\":" + labelled + "}";
    std::string ids2 =
        "[\"" + KeyId(obj) + "\",\"" + KeyId(labelled) + "\"]";
    Case c = base;
    std::string t2 = w.Targets(3, kBuilder, keys2, ids2);
    c.targets = Envelope(w, kTuf, t2, {S(w.r1), S(w.r2)});
    c.release = Envelope(w, kRelease, statement,
                         {S(w.p1), {&w.p1, KeyId(labelled)}});
    CHECK(Code(w, root1, c, in) == Error::kReleaseSignatures);
  }
  // Too few signatures, signatures by unlisted or wrong keys.
  {
    Case c = base;
    c.targets = Envelope(w, kTuf, targets, {S(w.r1), S(w.r1)});
    CHECK(Code(w, root1, c, in) == Error::kTargetsSignatures);
    c = base;
    c.release = Envelope(w, kRelease, statement,
                         {S(w.p1), {&w.stranger, S(w.p2).keyid}});
    CHECK(Code(w, root1, c, in) == Error::kReleaseSignatures);
    c = base;
    c.release = Envelope(w, kRelease, statement, {S(w.p1), S(w.stranger)});
    CHECK(Code(w, root1, c, in) == Error::kReleaseSignatures);
  }
  // Envelope and statement problems.
  {
    Case c = base;
    c.release = Envelope(w, kTuf, statement, {S(w.p1), S(w.p2)});
    CHECK(Code(w, root1, c, in) == Error::kPayloadType);
    c = base;
    c.release = Envelope(w, kRelease, statement + " ", {S(w.p1), S(w.p2)});
    CHECK(Code(w, root1, c, in) == Error::kNonCanonical);
    c = base;
    std::string extra = Canonical(statement.substr(0, statement.size() - 1) +
                                  ",\"zzz\":1}");
    c.release = Envelope(w, kRelease, extra, {S(w.p1), S(w.p2)});
    CHECK(Code(w, root1, c, in) == Error::kSchema);
    c = base;
    std::string t_other = w.Targets(3, kBuilder + std::string("x"), dkeys,
                                    dids);
    c.targets = Envelope(w, kTuf, t_other, {S(w.r1), S(w.r2)});
    CHECK(Code(w, root1, c, in) == Error::kBuilder);
    c = base;
    std::string bad_id = targets;
    std::string id = S(w.p1).keyid;
    bad_id.replace(bad_id.find(id), 64, std::string(64, '0'));
    c.targets = Envelope(w, kTuf, Canonical(bad_id), {S(w.r1), S(w.r2)});
    // The map key changed but the roles still name the old id: schema first.
    CHECK(Code(w, root1, c, in) == Error::kSchema);
  }
  // Delegations: duplicate role names and repeated paths are E_SCHEMA, so a
  // role can never hide behind another (FORMAT.md §5.2, Appendix B.15).
  {
    const char* bad[][2] = {
        {"cave", "[\"other\"]"},          // duplicate role name
        {"other", "[\"cave\"]"},          // product in two roles
        {"other", "[\"x\",\"x\"]"},       // twice in one role
        {"other", "[\"X Y\",\"X Y\"]"},   // not an id, still unique
    };
    for (const auto& b : bad) {
      Case c = base;
      c.targets = Envelope(w, kTuf, w.Targets(3, kBuilder, dkeys, dids, b[0], b[1]),
                           {S(w.r1), S(w.r2)});
      CHECK(Code(w, root1, c, in) == Error::kSchema);
    }
    Case c = base;
    c.targets = Envelope(
        w, kTuf, w.Targets(3, kBuilder, dkeys, dids, "other", "[\"a\",\"b\"]"),
        {S(w.r1), S(w.r2)});
    CHECK(Run(w, root1, c, in, &out, &e));
  }
  // Artifact names "." and ".." are E_SCHEMA (§6).
  for (const char* dot : {".", ".."}) {
    std::string s = statement;
    s.replace(s.find("cave.eif"), 8, dot);
    Case c = base;
    c.release = Envelope(w, kRelease, s, {S(w.p1), S(w.p2)});
    CHECK(Code(w, root1, c, in) == Error::kSchema);
  }
  // Key id mismatch alone.
  {
    std::string obj = KeyObject(w.p1);
    std::string obj2 = KeyObject(w.p2);
    std::string keys_bad = "{\"" + KeyId(obj) + "\":" + KeyObject(w.p1, "dev") +
                           ",\"" + KeyId(obj2) + "\":" + obj2 + "}";
    Case c = base;
    c.targets = Envelope(w, kTuf, w.Targets(3, kBuilder, keys_bad, dids),
                         {S(w.r1), S(w.r2)});
    CHECK(Code(w, root1, c, in) == Error::kKeyId);
  }
  // Rekor.
  {
    Case c = base;
    RekorOptions o;
    o.wrong_digest = true;
    c.release = Envelope(w, kRelease, statement, {S(w.p1), S(w.p2)}, o);
    CHECK(Code(w, root1, c, in) == Error::kRekorEntry);
    o = RekorOptions();
    o.entry_key = &w.stranger;
    c.release = Envelope(w, kRelease, statement, {S(w.p1), S(w.p2)}, o);
    CHECK(Code(w, root1, c, in) == Error::kRekorSigner);
    o = RekorOptions();
    o.entry_key = &w.r1;  // a root key, not a counted release signer
    c.release = Envelope(w, kRelease, statement, {S(w.p1), S(w.p2)}, o);
    CHECK(Code(w, root1, c, in) == Error::kRekorSigner);
    o = RekorOptions();
    o.bad_inclusion = true;
    c.release = Envelope(w, kRelease, statement, {S(w.p1), S(w.p2)}, o);
    CHECK(Code(w, root1, c, in) == Error::kRekorInclusion);
    o = RekorOptions();
    o.bad_checkpoint = true;
    c.release = Envelope(w, kRelease, statement, {S(w.p1), S(w.p2)}, o);
    CHECK(Code(w, root1, c, in) == Error::kRekorCheckpoint);
  }
  // Only an authenticated rekorV1 entry follows shards. All test heads,
  // including the malformed ones, are signed over their actual origin.
  {
    auto trust = [&](const std::string& fields, uint64_t version = 1) {
      return w.Root(version, root_keys, 2, "2028-11-25T00:00:00Z", fields);
    };
    const std::string service = R"("rekorV1":"rekor.sigstore.dev",)";
    const std::string approved = trust(service);
    const std::string exact = trust(R"("origin":"rekor.sigstore.dev - 1",)");
    for (const char* fields :
         {"", R"("rekorV1":true,)", R"("rekorV1":"rekor.example",)",
          R"("origin":"x","rekorV1":"rekor.sigstore.dev",)",
          R"("origin":false,"rekorV1":"rekor.sigstore.dev",)"}) {
      CHECK(Code(w, trust(fields), base, in) == Error::kSchema);
    }

    RekorOptions o;
    o.name = "rekor.sigstore.dev";
    o.origin = "rekor.sigstore.dev - 1";
    Case c;
    c.targets = Envelope(w, kTuf, targets, {S(w.r1), S(w.r3)}, o);
    auto release = [&] {
      c.release = Envelope(w, kRelease, statement, {S(w.p1), S(w.p2)}, o);
    };
    release();
    CHECK(Run(w, exact, c, in, &out, &e));
    o.origin = "rekor.sigstore.dev - 9223372036854775807";
    release();
    CHECK(Run(w, approved, c, in, &out, &e));
    CHECK(Code(w, exact, c, in) == Error::kRekorCheckpoint);

    // The new selector cannot authorize its own root rotation.
    Case rotation = c;
    std::string next = trust(service, 2);
    rotation.roots =
        "[" + Envelope(w, kTuf, next, {S(w.r1), S(w.r3)}, o) + "]";
    CHECK(Code(w, exact, rotation, in) == Error::kRekorCheckpoint);
    RekorOptions old = o;
    old.origin = "rekor.sigstore.dev - 1";
    rotation.roots =
        "[" + Envelope(w, kTuf, next, {S(w.r1), S(w.r3)}, old) + "]";
    CHECK(Run(w, exact, rotation, in, &out, &e));

    // Correct origin and name, untrusted log key.
    World other;
    c.release = Envelope(other, kRelease, statement, {S(w.p1), S(w.p2)}, o);
    CHECK(Code(w, approved, c, in) == Error::kRekorCheckpoint);
    o.name = "rekor.sigstore.dev.example";
    release();
    CHECK(Code(w, approved, c, in) == Error::kRekorCheckpoint);
    o.origin = "rekor.sigstore.dev - 1";
    release();
    CHECK(Run(w, exact, c, in, &out, &e));  // Original name semantics.
    o.name = "rekor.sigstore.dev";
    for (const char* id : {"", "0", "01", "+1", "-1", " 1", "1 ", "1x",
                           "9223372036854775808", "10000000000000000000"}) {
      o.origin = std::string("rekor.sigstore.dev - ") + id;
      release();
      CHECK(Code(w, approved, c, in) == Error::kRekorCheckpoint);
    }
    for (const char* origin : {"rekor.sigstore.dev", "rekor.sigstore.dev-1",
                               "rekor.sigstore.dev.example - 1", kOrigin}) {
      o.origin = origin;
      release();
      CHECK(Code(w, approved, c, in) == Error::kRekorCheckpoint);
    }
    o.origin = "rekor.sigstore.dev - 2";
    o.bad_checkpoint = true;
    release();
    CHECK(Code(w, approved, c, in) == Error::kRekorCheckpoint);
    o.bad_checkpoint = false;
    o.bad_inclusion = true;
    release();
    CHECK(Code(w, approved, c, in) == Error::kRekorInclusion);
  }
  // Root rotation: v2 has new keys and needs both thresholds.
  {
    TestKey n1, n2;
    std::vector<const TestKey*> new_keys = {&n1, &n2};
    std::string root2 = w.Root(2, new_keys, 2);
    Case c = base;
    c.targets = Envelope(w, kTuf, w.Targets(3, kBuilder, dkeys, dids),
                         {S(n1), S(n2)});
    c.roots = "[" + Envelope(w, kTuf, root1, {S(w.r1), S(w.r2)}) + "," +
              Envelope(w, kTuf, root2, {S(w.r1), S(w.r2), S(n1), S(n2)}) +
              "]";
    CHECK(Run(w, root1, c, in, &out, &e));
    CHECK(out.new_state.root_version == 2);
    CHECK(std::string(out.root_payload.begin(), out.root_payload.end()) ==
          root2);
    // Old targets signers no longer count under root v2.
    Case old_targets = c;
    old_targets.targets = base.targets;
    CHECK(Code(w, root1, old_targets, in) == Error::kTargetsSignatures);
    // Only the old threshold.
    c.roots = "[" + Envelope(w, kTuf, root2, {S(w.r1), S(w.r2), S(n1)}) + "]";
    CHECK(Code(w, root1, c, in) == Error::kRootSignatures);
    // Only the new threshold.
    c.roots = "[" + Envelope(w, kTuf, root2, {S(n1), S(n2), S(w.r1)}) + "]";
    CHECK(Code(w, root1, c, in) == Error::kRootSignatures);
    // Skipping a version.
    std::string root3 = w.Root(3, new_keys, 2);
    c.roots = "[" + Envelope(w, kTuf, root3, {S(w.r1), S(w.r2), S(n1), S(n2)}) +
              "]";
    CHECK(Code(w, root1, c, in) == Error::kRootVersion);
    // A root's Rekor entry under a key only the new root lists is rejected
    // (FORMAT.md §7.3 step 2.5).
    RekorOptions o;
    o.entry_key = &n2;
    c.roots = "[" +
              Envelope(w, kTuf, root2, {S(w.r1), S(w.r2), S(n1), S(n2)}, o) +
              "]";
    CHECK(Code(w, root1, c, in) == Error::kRekorSigner);
    o.entry_key = &w.r2;
    c.roots = "[" +
              Envelope(w, kTuf, root2, {S(w.r1), S(w.r2), S(n1), S(n2)}, o) +
              "]";
    CHECK(Run(w, root1, c, in, &out, &e));
  }
  // Mutations: any byte change or truncation must give an error code, never
  // a crash (run under ASan/UBSan by `make asan`).
  {
    std::string bundle =
        "{\"mediaType\":\"application/vnd.shipside.bundle.v1+json\",\"root\":"
        "[],\"targets\":" +
        base.targets + ",\"release\":" + base.release + "}";
    uint32_t seed = 12345;
    auto next = [&seed]() {
      seed = seed * 1103515245u + 12345u;
      return seed >> 8;
    };
    const char kBytes[] = "{}[],:\"\\ 0aA=+/-\x00\x80\x7f";
    int rejected = 0;
    for (int i = 0; i < 3000; ++i) {
      std::string m = bundle;
      int edits = 1 + static_cast<int>(next() % 3);
      for (int j = 0; j < edits; ++j) {
        size_t pos = next() % m.size();
        m[pos] = kBytes[next() % (sizeof(kBytes) - 1)];
      }
      if (i % 10 == 0)
        m.resize(next() % m.size());
      shipside::Inputs mi = in;
      mi.trusted_root.data = reinterpret_cast<const uint8_t*>(root1.data());
      mi.trusted_root.size = root1.size();
      shipside::Verified mo;
      Error me;
      if (!shipside::VerifyBundle(reinterpret_cast<const uint8_t*>(m.data()),
                                  m.size(), mi, &mo, &me)) {
        ++rejected;
        CHECK(shipside::ErrorCode(me)[0] == 'E');
      }
    }
    CHECK(rejected > 2000);
  }
  RunHolderTests(w, in, statement);
  // Bundle shape.
  {
    Case c = base;
    c.roots = "{}";
    CHECK(Code(w, root1, c, in) == Error::kSchema);
    c = base;
    c.release = "[]";
    CHECK(Code(w, root1, c, in) == Error::kSchema);
  }
}
