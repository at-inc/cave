// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// shipside-verify --bundle F --trusted-root F --product P --channel C
//                 [--now N] [--root-version N --targets-version N --floor N]
//
// Prints one JSON line. Exit status: 0 verified, 1 rejected, 2 usage or I/O.

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <string>
#include <vector>

#include "shipside/verify.h"

namespace {

bool ReadFile(const char* path, std::vector<uint8_t>* out) {
  FILE* f = fopen(path, "rb");
  if (!f)
    return false;
  uint8_t buf[65536];
  size_t n;
  bool ok = true;
  while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
    // Anything this large is rejected anyway; stop reading early.
    if (out->size() > (64u << 20)) {
      break;
    }
    out->insert(out->end(), buf, buf + n);
  }
  if (ferror(f))
    ok = false;
  fclose(f);
  return ok;
}

bool ParseU64(const char* s, uint64_t* out) {
  if (!*s || *s < '0' || *s > '9')
    return false;
  errno = 0;
  char* end = nullptr;
  unsigned long long v = strtoull(s, &end, 10);
  if (errno || *end)
    return false;
  *out = v;
  return true;
}

int Usage() {
  fprintf(stderr,
          "usage: shipside-verify --bundle F --trusted-root F --product P "
          "--channel C [--now N] [--root-version N --targets-version N "
          "--floor N]\n");
  return 2;
}

}  // namespace

int main(int argc, char** argv) {
  const char* bundle_path = nullptr;
  const char* root_path = nullptr;
  shipside::Inputs inputs;
  bool have_product = false, have_channel = false, have_now = false;
  for (int i = 1; i < argc; ++i) {
    const char* flag = argv[i];
    if (i + 1 >= argc)
      return Usage();
    const char* value = argv[++i];
    if (!strcmp(flag, "--bundle")) {
      bundle_path = value;
    } else if (!strcmp(flag, "--trusted-root")) {
      root_path = value;
    } else if (!strcmp(flag, "--product")) {
      inputs.product = value;
      have_product = true;
    } else if (!strcmp(flag, "--channel")) {
      inputs.channel = value;
      have_channel = true;
    } else if (!strcmp(flag, "--now")) {
      if (!ParseU64(value, &inputs.now))
        return Usage();
      have_now = true;
    } else if (!strcmp(flag, "--root-version")) {
      if (!ParseU64(value, &inputs.state.root_version))
        return Usage();
    } else if (!strcmp(flag, "--targets-version")) {
      if (!ParseU64(value, &inputs.state.targets_version))
        return Usage();
    } else if (!strcmp(flag, "--floor")) {
      if (!ParseU64(value, &inputs.state.floor))
        return Usage();
    } else {
      return Usage();
    }
  }
  if (!bundle_path || !root_path || !have_product || !have_channel)
    return Usage();
  if (!have_now)
    inputs.now = static_cast<uint64_t>(time(nullptr));

  std::vector<uint8_t> bundle, root;
  if (!ReadFile(bundle_path, &bundle)) {
    fprintf(stderr, "shipside-verify: cannot read %s\n", bundle_path);
    return 2;
  }
  if (!ReadFile(root_path, &root)) {
    fprintf(stderr, "shipside-verify: cannot read %s\n", root_path);
    return 2;
  }
  inputs.trusted_root.data = root.data();
  inputs.trusted_root.size = root.size();

  shipside::Verified verified;
  shipside::Error error;
  if (!shipside::VerifyBundle(bundle.data(), bundle.size(), inputs, &verified,
                              &error)) {
    printf("{\"ok\":false,\"error\":\"%s\"}\n", shipside::ErrorCode(error));
    return 1;
  }
  printf(
      "{\"ok\":true,\"releaseId\":\"%s\",\"sequence\":%llu,\"newState\":{"
      "\"rootVersion\":%llu,\"targetsVersion\":%llu,\"floor\":%llu}}\n",
      shipside::HexDigest(verified.release_id).c_str(),
      static_cast<unsigned long long>(verified.statement.sequence),
      static_cast<unsigned long long>(verified.new_state.root_version),
      static_cast<unsigned long long>(verified.new_state.targets_version),
      static_cast<unsigned long long>(verified.new_state.floor));
  return 0;
}
