// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Unit tests for the JSON parser and serializer, encodings, DER, ECDSA,
// inclusion proofs, checkpoints and the artifact check.

#include <string.h>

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
using shipside::internal::JsonValue;
using shipside::internal::Point;
using shipside_test::B64;
using shipside_test::Bytes;
using shipside_test::TestKey;

bool Parses(const std::string& s) {
  JsonValue v;
  return shipside::internal::ParseJson(
      reinterpret_cast<const uint8_t*>(s.data()), s.size(), &v);
}

std::string Canonical(const std::string& s) {
  JsonValue v;
  if (!shipside::internal::ParseJson(
          reinterpret_cast<const uint8_t*>(s.data()), s.size(), &v)) {
    return "<invalid>";
  }
  std::vector<uint8_t> out;
  shipside::internal::AppendCanonical(v, &out);
  return std::string(out.begin(), out.end());
}

void TestJson() {
  CHECK(Parses("{}"));
  CHECK(Parses(" \t\r\n{ \"a\" : 1 , \"b\":[ ] }\n"));
  CHECK(Parses("{\"a\":\"x\\\"y\\\\z\"}"));
  CHECK(Parses("{\"a\":9007199254740991}"));
  CHECK(Parses("{\"a\":[0,true,false,\"\",{}]}"));
  CHECK(Parses("{\"\":1}"));

  CHECK(!Parses(""));
  CHECK(!Parses("   "));
  CHECK(!Parses("[]"));
  CHECK(!Parses("\"x\""));
  CHECK(!Parses("1"));
  CHECK(!Parses("{\"a\":null}"));
  CHECK(!Parses("{\"a\":01}"));
  CHECK(!Parses("{\"a\":00}"));
  CHECK(!Parses("{\"a\":-1}"));
  CHECK(!Parses("{\"a\":-0}"));
  CHECK(!Parses("{\"a\":1.0}"));
  CHECK(!Parses("{\"a\":1e3}"));
  CHECK(!Parses("{\"a\":9007199254740992}"));
  CHECK(!Parses("{\"a\":12345678901234567}"));
  CHECK(!Parses("{\"a\":\"\\n\"}"));
  CHECK(!Parses("{\"a\":\"\\u0041\"}"));
  CHECK(!Parses("{\"a\":\"\\/\"}"));
  CHECK(!Parses("{\"a\":\"\\\"}"));
  CHECK(!Parses("{\"a\":\"\t\"}"));
  CHECK(!Parses("{\"a\":\"\x7f\"}"));
  CHECK(!Parses("{\"a\":\"\xc3\xa9\"}"));
  CHECK(!Parses("{\"a\":\"\x1f\"}"));
  CHECK(!Parses("{\"a\":1,\"a\":2}"));
  CHECK(!Parses("{\"\\\"\":1,\"\\\"\":2}"));
  CHECK(!Parses("{\"a\":{\"b\":1,\"b\":1}}"));
  CHECK(Parses("{\"a\":{\"b\":1},\"b\":{\"a\":1}}"));
  CHECK(!Parses("{\"a\":1,}"));
  CHECK(!Parses("{\"a\":[1,]}"));
  CHECK(!Parses("{,}"));
  CHECK(!Parses("{\"a\" 1}"));
  CHECK(!Parses("{\"a\":1}x"));
  CHECK(!Parses("{\"a\":1}{}"));
  CHECK(!Parses("{\"a\":tru}"));
  CHECK(!Parses("{\"a\":truex}"));
  CHECK(!Parses("{\"a\":True}"));
  CHECK(!Parses("{\"a\":1}\f"));
  CHECK(!Parses("{a:1}"));
  CHECK(!Parses("{'a':1}"));
  CHECK(!Parses("{\"a\":\"x"));
  CHECK(!Parses("{\"a\":"));
  CHECK(!Parses(std::string("{\"a\":1}\0", 8)));
  CHECK(!Parses("\xef\xbb\xbf{}"));

  // Depth: the top-level object is depth 1; 32 is the maximum.
  std::string deep = "{\"a\":";
  for (int i = 0; i < 30; ++i)
    deep += "[";
  deep += "{}";
  for (int i = 0; i < 30; ++i)
    deep += "]";
  deep += "}";
  CHECK(Parses(deep));  // 1 + 30 + 1 = 32
  std::string deeper = "{\"a\":";
  for (int i = 0; i < 31; ++i)
    deeper += "[";
  deeper += "{}";
  for (int i = 0; i < 31; ++i)
    deeper += "]";
  deeper += "}";
  CHECK(!Parses(deeper));  // 33
  std::string very_deep(100000, '[');
  CHECK(!Parses("{\"a\":" + very_deep));

  // Canonical form.
  CHECK(Canonical("{ \"b\" : 1 , \"a\" : [ true , false , { \"d\" : \"x\" , "
                  "\"c\" : \"y\" } ] }") ==
        "{\"a\":[true,false,{\"c\":\"y\",\"d\":\"x\"}],\"b\":1}");
  CHECK(Canonical("{\"ab\":1,\"a\":2,\"\":3}") == "{\"\":3,\"a\":2,\"ab\":1}");
  // Sorted by decoded bytes: '"' (0x22) < '#' (0x23), though the raw
  // escape starts with '\' (0x5c).
  CHECK(Canonical("{\"#\":1,\"\\\"z\":2}") == "{\"\\\"z\":2,\"#\":1}");
  CHECK(Canonical("{\"a\":\"\\\\\\\"\"}") == "{\"a\":\"\\\\\\\"\"}");
  CHECK(Canonical("{\"Z\":0,\"a\":0,\"_\":0}") == "{\"Z\":0,\"_\":0,\"a\":0}");

  // Accessors.
  std::string doc = "{\"s\":\"a\\\\b\\\"c\",\"n\":42,\"t\":true,\"o\":{\"x\":"
                    "[1,2,3]}}";
  JsonValue root, v;
  CHECK(shipside::internal::ParseJson(
      reinterpret_cast<const uint8_t*>(doc.data()), doc.size(), &root));
  std::string s;
  uint64_t n = 0;
  bool b = false;
  CHECK(root.Find("s", &v) && v.GetString(&s) && s == "a\\b\"c");
  CHECK(v.StringEquals("a\\b\"c") && !v.StringEquals("a\\b\"") &&
        !v.StringEquals("a\\b\"cd"));
  CHECK(root.Find("n", &v) && v.GetUint(&n) && n == 42 && !v.GetString(&s));
  CHECK(root.Find("t", &v) && v.GetBool(&b) && b);
  CHECK(root.Find("o", &v) && v.is_object() && v.Count() == 1);
  CHECK(v.Find("x", &v) && v.is_array() && v.Count() == 3);
  CHECK(!root.Find("missing", &v));
  CHECK(root.Count() == 4);
}

void TestBase64() {
  std::vector<uint8_t> out;
  CHECK(shipside::internal::Base64Decode("", &out) && out.empty());
  CHECK(shipside::internal::Base64Decode("Zg==", &out) && out == Bytes("f"));
  CHECK(shipside::internal::Base64Decode("Zm8=", &out) && out == Bytes("fo"));
  CHECK(shipside::internal::Base64Decode("Zm9v", &out) && out == Bytes("foo"));
  CHECK(shipside::internal::Base64Decode("+/+/", &out) && out.size() == 3);
  CHECK(!shipside::internal::Base64Decode("Zg", &out));
  CHECK(!shipside::internal::Base64Decode("Zg=", &out));
  CHECK(!shipside::internal::Base64Decode("Zh==", &out));  // trailing bits
  CHECK(!shipside::internal::Base64Decode("Zm9=", &out));  // trailing bits
  CHECK(!shipside::internal::Base64Decode("Zg=a", &out));
  CHECK(!shipside::internal::Base64Decode("Z===", &out));
  CHECK(!shipside::internal::Base64Decode("====", &out));
  CHECK(!shipside::internal::Base64Decode("Zg==Zg==", &out));
  CHECK(!shipside::internal::Base64Decode("Zm9v\n", &out));
  CHECK(!shipside::internal::Base64Decode("Zm 9v", &out));
  CHECK(!shipside::internal::Base64Decode("-_-_", &out));
  CHECK(!shipside::internal::Base64Decode("Zm9vYg", &out));
  for (size_t len = 0; len < 40; ++len) {
    std::vector<uint8_t> data(len);
    for (size_t i = 0; i < len; ++i)
      data[i] = static_cast<uint8_t>(i * 37 + 11);
    CHECK(shipside::internal::Base64Decode(B64(data), &out) && out == data);
  }

  std::vector<uint8_t> hex;
  CHECK(shipside::internal::HexDecode("00ff10", &hex) && hex.size() == 3 &&
        hex[1] == 0xff);
  CHECK(shipside::internal::HexDecode("", &hex) && hex.empty());
  CHECK(!shipside::internal::HexDecode("00FF", &hex));
  CHECK(!shipside::internal::HexDecode("0", &hex));
  CHECK(!shipside::internal::HexDecode("0g", &hex));
  CHECK(shipside::internal::IsHexOfSize("abcd", 2));
  CHECK(!shipside::internal::IsHexOfSize("abcd", 3));
  CHECK(!shipside::internal::IsHexOfSize("ABCD", 2));
  CHECK(shipside::internal::HexEncode(hex.data(), 0).empty());
}

void TestTimestampAndId() {
  uint64_t t = 1;
  CHECK(shipside::internal::ParseTimestamp("1970-01-01T00:00:00Z", &t) &&
        t == 0);
  CHECK(shipside::internal::ParseTimestamp("2000-02-29T00:00:00Z", &t) &&
        t == 951782400);
  CHECK(shipside::internal::ParseTimestamp("2028-11-25T00:00:00Z", &t) &&
        t == 1858723200);
  CHECK(shipside::internal::ParseTimestamp("2024-12-31T23:59:59Z", &t) &&
        t == 1735689599);
  CHECK(shipside::internal::ParseTimestamp("9999-12-31T23:59:59Z", &t) &&
        t == 253402300799ULL);
  const char* bad[] = {
      "1969-12-31T23:59:59Z", "2001-02-29T00:00:00Z", "2100-02-29T00:00:00Z",
      "2024-13-01T00:00:00Z", "2024-00-10T00:00:00Z", "2024-01-00T00:00:00Z",
      "2024-04-31T00:00:00Z", "2024-01-01T24:00:00Z", "2024-01-01T23:60:00Z",
      "2024-01-01T23:59:60Z", "2024-01-01T00:00:00z", "2024-01-01t00:00:00Z",
      "2024-01-01T00:00:00.0Z", "2024-01-01T00:00:00+00:00",
      "2024-1-01T00:00:00Z", "+024-01-01T00:00:00Z", "2024-01-01 00:00:00Z",
      ""};
  for (const char* s : bad)
    CHECK(!shipside::internal::ParseTimestamp(s, &t));
  CHECK(shipside::internal::ParseTimestamp("2400-02-29T00:00:00Z", &t));

  CHECK(shipside::internal::IsId("a"));
  CHECK(shipside::internal::IsId("0"));
  CHECK(shipside::internal::IsId("cave-1"));
  CHECK(shipside::internal::IsId("a-"));
  CHECK(shipside::internal::IsId(std::string(64, 'a')));
  CHECK(!shipside::internal::IsId(std::string(65, 'a')));
  CHECK(!shipside::internal::IsId(""));
  CHECK(!shipside::internal::IsId("-a"));
  CHECK(!shipside::internal::IsId("A"));
  CHECK(!shipside::internal::IsId("a_b"));
  CHECK(!shipside::internal::IsId("a.b"));
}

bool Der(const std::vector<uint8_t>& der) {
  uint8_t r[32], s[32];
  return shipside::internal::ParseDerSignature(der.data(), der.size(), r, s);
}

std::vector<uint8_t> DerOf(const std::vector<uint8_t>& r,
                           const std::vector<uint8_t>& s) {
  std::vector<uint8_t> out = {0x30,
                              static_cast<uint8_t>(r.size() + s.size() + 4),
                              0x02, static_cast<uint8_t>(r.size())};
  out.insert(out.end(), r.begin(), r.end());
  out.push_back(0x02);
  out.push_back(static_cast<uint8_t>(s.size()));
  out.insert(out.end(), s.begin(), s.end());
  return out;
}

void TestDer() {
  const std::vector<uint8_t> n = {
      0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
      0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
  std::vector<uint8_t> n_minus_1 = n;
  n_minus_1[31] = 0x50;
  std::vector<uint8_t> padded_n1 = {0x00};
  padded_n1.insert(padded_n1.end(), n_minus_1.begin(), n_minus_1.end());
  std::vector<uint8_t> padded_n = {0x00};
  padded_n.insert(padded_n.end(), n.begin(), n.end());

  CHECK(Der({0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}));
  CHECK(Der(DerOf({0x00, 0x80}, {0x7f})));
  CHECK(Der(DerOf(padded_n1, padded_n1)));
  CHECK(!Der(DerOf(padded_n, {0x01})));         // r = n
  CHECK(!Der(DerOf({0x01}, padded_n)));         // s = n
  CHECK(!Der(DerOf(n_minus_1, {0x01})));        // negative (0xff...)
  CHECK(!Der(DerOf({0x00}, {0x01})));           // r = 0
  CHECK(!Der(DerOf({0x01}, {0x00})));           // s = 0
  CHECK(!Der(DerOf({0x80}, {0x01})));           // negative
  CHECK(!Der(DerOf({0x00, 0x01}, {0x01})));     // non-minimal
  CHECK(!Der(DerOf({0x00, 0x00, 0x80}, {0x01})));
  CHECK(!Der(DerOf({}, {0x01})));               // Lr = 0
  std::vector<uint8_t> big(34, 0x01);
  big[0] = 0x00;
  big[1] = 0x80;
  CHECK(!Der(DerOf(big, {0x01})));              // Lr = 34
  std::vector<uint8_t> v = {0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01};
  std::vector<uint8_t> trailing = v;
  trailing.push_back(0x00);
  CHECK(!Der(trailing));                        // byte after the sequence
  trailing[1] = 0x07;
  CHECK(!Der(trailing));                        // byte after s, inside L
  std::vector<uint8_t> wrong = v;
  wrong[0] = 0x31;
  CHECK(!Der(wrong));
  wrong = v;
  wrong[2] = 0x03;
  CHECK(!Der(wrong));
  wrong = v;
  wrong[1] = 0x05;
  CHECK(!Der(wrong));
  std::vector<uint8_t> long_form = {0x30, 0x81, 0x06, 0x02, 0x01,
                                    0x01, 0x02, 0x01, 0x01};
  CHECK(!Der(long_form));
  std::vector<uint8_t> long_int = {0x30, 0x07, 0x02, 0x81, 0x01,
                                   0x01, 0x02, 0x01, 0x01};
  CHECK(!Der(long_int));
  CHECK(!Der({}));
  CHECK(!Der({0x30, 0x00}));

  // ECDSA.
  TestKey key, other;
  Digest d = shipside::internal::Sha256(
      reinterpret_cast<const uint8_t*>("hello"), 5);
  Digest d2 = d;
  d2[0] ^= 1;
  std::vector<uint8_t> sig = key.Sign(d);
  std::vector<uint8_t> high = key.Sign(d, true);
  CHECK(shipside::internal::VerifySignature(key.point(), d, sig.data(),
                                            sig.size()));
  CHECK(shipside::internal::VerifySignature(key.point(), d, high.data(),
                                            high.size()));  // high-S valid
  CHECK(!shipside::internal::VerifySignature(key.point(), d2, sig.data(),
                                             sig.size()));
  CHECK(!shipside::internal::VerifySignature(other.point(), d, sig.data(),
                                             sig.size()));
  std::vector<uint8_t> extra = sig;
  extra.push_back(0);
  CHECK(!shipside::internal::VerifySignature(key.point(), d, extra.data(),
                                             extra.size()));

  // Points.
  CHECK(shipside::internal::IsValidPoint(key.point().data()));
  Point p = key.point();
  p[0] = 0x02;
  CHECK(!shipside::internal::IsValidPoint(p.data()));
  p = key.point();
  p[64] ^= 1;
  CHECK(!shipside::internal::IsValidPoint(p.data()));
  p.fill(0);
  p[0] = 0x04;
  CHECK(!shipside::internal::IsValidPoint(p.data()));
  p.fill(0xff);
  p[0] = 0x04;
  CHECK(!shipside::internal::IsValidPoint(p.data()));
}

// Reference RFC 9162 tree for the inclusion tests.
Digest Mth(const std::vector<Digest>& leaves, size_t lo, size_t hi) {
  if (hi - lo == 1)
    return leaves[lo];
  size_t k = 1;
  while (k * 2 < hi - lo)
    k *= 2;
  Digest l = Mth(leaves, lo, lo + k);
  Digest r = Mth(leaves, lo + k, hi);
  uint8_t buf[65];
  buf[0] = 1;
  memcpy(buf + 1, l.data(), 32);
  memcpy(buf + 33, r.data(), 32);
  return shipside::internal::Sha256(buf, 65);
}

void Path(const std::vector<Digest>& leaves, size_t m, size_t lo, size_t hi,
          std::vector<Digest>* out) {
  if (hi - lo <= 1)
    return;
  size_t k = 1;
  while (k * 2 < hi - lo)
    k *= 2;
  if (m < k) {
    Path(leaves, m, lo, lo + k, out);
    out->push_back(Mth(leaves, lo + k, hi));
  } else {
    Path(leaves, m - k, lo + k, hi, out);
    out->push_back(Mth(leaves, lo, lo + k));
  }
}

void TestInclusion() {
  using shipside::internal::VerifyInclusion;
  for (size_t size = 1; size <= 20; ++size) {
    std::vector<Digest> leaves;
    for (size_t i = 0; i < size; ++i) {
      uint8_t b = static_cast<uint8_t>(i);
      leaves.push_back(shipside::internal::LeafHash(&b, 1));
    }
    Digest root = Mth(leaves, 0, size);
    for (size_t m = 0; m < size; ++m) {
      std::vector<Digest> path;
      Path(leaves, m, 0, size, &path);
      CHECK(VerifyInclusion(leaves[m], m, size, path, root));
      if (size > 1) {
        CHECK(!VerifyInclusion(leaves[m], (m + 1) % size, size, path, root));
        CHECK(!VerifyInclusion(leaves[(m + 1) % size], m, size, path, root));
      }
      std::vector<Digest> longer = path;
      longer.push_back(root);
      CHECK(!VerifyInclusion(leaves[m], m, size, longer, root));
      if (!path.empty()) {
        std::vector<Digest> shorter(path.begin(), path.end() - 1);
        CHECK(!VerifyInclusion(leaves[m], m, size, shorter, root));
        std::vector<Digest> flipped = path;
        flipped[0][5] ^= 1;
        CHECK(!VerifyInclusion(leaves[m], m, size, flipped, root));
      }
      Digest bad_root = root;
      bad_root[0] ^= 1;
      CHECK(!VerifyInclusion(leaves[m], m, size, path, bad_root));
    }
    CHECK(!VerifyInclusion(leaves[0], size, size, {}, root));
  }
  // Leaf hash prefixes 0x00.
  Digest a = shipside::internal::LeafHash(nullptr, 0);
  uint8_t zero = 0;
  CHECK(a == shipside::internal::Sha256(&zero, 1));
}

std::string Note(const std::string& text, const std::string& sig_lines) {
  return text + "\n" + sig_lines;
}

std::string SigLine(const TestKey& key, const std::string& name,
                    const std::string& text, const uint8_t hint[4]) {
  Digest d = shipside::internal::Sha256(
      reinterpret_cast<const uint8_t*>(text.data()), text.size());
  std::vector<uint8_t> blob(hint, hint + 4);
  std::vector<uint8_t> der = key.Sign(d);
  blob.insert(blob.end(), der.begin(), der.end());
  return "\xE2\x80\x94 " + name + " " + B64(blob) + "\n";
}

bool CheckNote(const std::string& note,
               const std::vector<shipside::internal::TrustedLog>& logs,
               uint64_t size, const Digest& root) {
  return shipside::internal::VerifyCheckpoint(
      reinterpret_cast<const uint8_t*>(note.data()), note.size(), logs, size,
      root);
}

void TestCheckpointAndPem() {
  TestKey log_key, other;
  shipside::internal::TrustedLog log;
  log.origin = "rekor.example - 42";
  log.key = log_key.point();
  shipside::internal::ComputeKeyHint(&log);
  std::vector<shipside::internal::TrustedLog> logs = {log};
  Digest root = shipside::internal::Sha256(
      reinterpret_cast<const uint8_t*>("root"), 4);
  std::string root_b64 = B64(std::vector<uint8_t>(root.begin(), root.end()));
  std::string text = log.origin + "\n1234\n" + root_b64 + "\n";
  const uint8_t* hint = log.key_hint.data();
  std::string good = SigLine(log_key, "rekor.example", text, hint);

  CHECK(CheckNote(Note(text, good), logs, 1234, root));
  CHECK(CheckNote(Note(text, good.substr(0, good.size() - 1)), logs, 1234,
                  root));  // no final newline
  CHECK(!CheckNote(Note(text, good), logs, 1235, root));
  Digest other_root = root;
  other_root[1] ^= 1;
  CHECK(!CheckNote(Note(text, good), logs, 1234, other_root));
  // Unknown origin.
  std::vector<shipside::internal::TrustedLog> renamed = logs;
  renamed[0].origin = "other";
  CHECK(!CheckNote(Note(text, good), renamed, 1234, root));
  // Wrong key, right hint.
  CHECK(!CheckNote(Note(text, SigLine(other, "rekor.example", text, hint)), logs,
                   1234, root));
  // Right key, wrong hint.
  uint8_t bad_hint[4] = {hint[0], hint[1], hint[2],
                         static_cast<uint8_t>(hint[3] ^ 1)};
  CHECK(!CheckNote(Note(text, SigLine(log_key, "rekor.example", text, bad_hint)),
                   logs, 1234, root));
  // A bad line before a good one is ignored; other lines are ignored.
  std::string junk = "not a signature\n" +
                     SigLine(other, "x", text, other.point().data());
  CHECK(CheckNote(Note(text, junk + good), logs, 1234, root));
  // Extra text lines are signed and allowed.
  std::string text4 = text + "extension line\n";
  CHECK(CheckNote(Note(text4, SigLine(log_key, "n", text4, hint)), logs, 1234,
                  root));
  // Signature over a different text.
  CHECK(!CheckNote(Note(text4, good), logs, 1234, root));
  // Leading zero in tree size.
  std::string text0 = log.origin + "\n01234\n" + root_b64 + "\n";
  CHECK(!CheckNote(Note(text0, SigLine(log_key, "n", text0, hint)), logs, 1234,
                   root));
  // Fewer than three text lines.
  std::string text2 = log.origin + "\n1234\n";
  CHECK(!CheckNote(Note(text2, SigLine(log_key, "n", text2, hint)), logs, 1234,
                   root));
  // No blank line.
  CHECK(!CheckNote(text + good, logs, 1234, root));
  CHECK(!CheckNote("", logs, 1234, root));
  // Appendix B.9: a name with spaces, or no name, makes the line not match.
  CHECK(!CheckNote(Note(text, SigLine(log_key, "a b", text, hint)), logs,
                   1234, root));
  {
    std::string named = SigLine(log_key, "n", text, hint);
    std::string nameless = "\xE2\x80\x94 " + named.substr(6);
    CHECK(!CheckNote(Note(text, nameless), logs, 1234, root));
    std::string two_spaces = "\xE2\x80\x94 n  " + named.substr(6);
    CHECK(!CheckNote(Note(text, two_spaces), logs, 1234, root));
    CHECK(CheckNote(Note(text, nameless + named), logs, 1234, root));
  }

  // PEM.
  Point p;
  std::string pem = log_key.Pem();
  CHECK(shipside::internal::ParsePemPublicKey(
            reinterpret_cast<const uint8_t*>(pem.data()), pem.size(), &p) &&
        p == log_key.point());
  std::string no_nl = pem.substr(0, pem.size() - 1);
  CHECK(shipside::internal::ParsePemPublicKey(
      reinterpret_cast<const uint8_t*>(no_nl.data()), no_nl.size(), &p));
  std::string two_nl = pem + "\n";
  CHECK(!shipside::internal::ParsePemPublicKey(
      reinterpret_cast<const uint8_t*>(two_nl.data()), two_nl.size(), &p));
  std::string crlf = pem;
  crlf.insert(26, "\r");
  CHECK(!shipside::internal::ParsePemPublicKey(
      reinterpret_cast<const uint8_t*>(crlf.data()), crlf.size(), &p));
  std::string empty_line = pem;
  empty_line.insert(27, "\n");
  CHECK(!shipside::internal::ParsePemPublicKey(
      reinterpret_cast<const uint8_t*>(empty_line.data()), empty_line.size(),
      &p));
  std::string one_line = "-----BEGIN PUBLIC KEY-----\n";
  {
    std::vector<uint8_t> spki(shipside::internal::kSpkiPrefix,
                              shipside::internal::kSpkiPrefix + 26);
    spki.insert(spki.end(), log_key.point().begin(), log_key.point().end());
    one_line += B64(spki) + "\n-----END PUBLIC KEY-----";
  }
  CHECK(shipside::internal::ParsePemPublicKey(
      reinterpret_cast<const uint8_t*>(one_line.data()), one_line.size(), &p));
  std::string short_lines = one_line;
  short_lines.insert(30, "\n");
  short_lines.insert(35, "\n");
  CHECK(shipside::internal::ParsePemPublicKey(
      reinterpret_cast<const uint8_t*>(short_lines.data()),
      short_lines.size(), &p));
  std::string cert = pem;
  cert.replace(11, 10, "CERTIFICAT");
  CHECK(!shipside::internal::ParsePemPublicKey(
      reinterpret_cast<const uint8_t*>(cert.data()), cert.size(), &p));
}

void TestArtifact() {
  shipside::Statement s;
  shipside::Artifact a;
  a.name = "app.bin";
  const uint8_t data[] = {1, 2, 3};
  a.sha256 = shipside::internal::Sha256(data, 3);
  a.size = 3;
  s.artifacts.push_back(a);
  shipside::Error e = shipside::Error::kParse;
  CHECK(shipside::VerifyArtifact(s, "app.bin", data, 3, &e));
  CHECK(!shipside::VerifyArtifact(s, "app.bin", data, 2, &e) &&
        e == shipside::Error::kArtifact);
  e = shipside::Error::kParse;
  CHECK(!shipside::VerifyArtifact(s, "other", data, 3, &e) &&
        e == shipside::Error::kArtifact);
  const uint8_t changed[] = {1, 2, 4};
  CHECK(!shipside::VerifyArtifact(s, "app.bin", changed, 3, &e));
  CHECK(shipside::VerifyArtifactDigest(s, "app.bin", a.sha256, 3, &e));
  CHECK(!shipside::VerifyArtifactDigest(s, "app.bin", a.sha256, 4, &e));
  CHECK(std::string(shipside::ErrorCode(shipside::Error::kArtifact)) ==
        "E_ARTIFACT");
  CHECK(std::string(shipside::ErrorCode(shipside::Error::kNoDelegation)) ==
        "E_NO_DELEGATION");
}

void TestBundleLimits() {
  shipside::Inputs in;
  shipside::Verified out;
  shipside::Error e = shipside::Error::kArtifact;
  CHECK(!shipside::VerifyBundle(nullptr, 0, in, &out, &e) &&
        e == shipside::Error::kParse);
  std::vector<uint8_t> big(8 * 1024 * 1024 + 1, ' ');
  big[0] = '{';
  big[1] = '}';
  CHECK(!shipside::VerifyBundle(big.data(), big.size(), in, &out, &e) &&
        e == shipside::Error::kParse);
  std::string wrong = "{\"mediaType\":\"x\"}";
  CHECK(!shipside::VerifyBundle(reinterpret_cast<const uint8_t*>(wrong.data()),
                                wrong.size(), in, &out, &e) &&
        e == shipside::Error::kSchema);
}

}  // namespace

void RunUnitTests() {
  TestJson();
  TestBase64();
  TestTimestampAndId();
  TestDer();
  TestInclusion();
  TestCheckpointAndPem();
  TestArtifact();
  TestBundleLimits();
}
