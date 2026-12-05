// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// shipside_tests [vectors-dir]

#include <stdio.h>

#include "test.h"

namespace shipside_test {

int& Failures() {
  static int failures = 0;
  return failures;
}

int& Checks() {
  static int checks = 0;
  return checks;
}

}  // namespace shipside_test

int main(int argc, char** argv) {
  const char* dir = argc > 1 ? argv[1] : "../vectors/v1";
  RunUnitTests();
  RunBundleTests();
  printf("unit: %d checks, %d failed\n", shipside_test::Checks(),
         shipside_test::Failures());
  int unit_failures = shipside_test::Failures();
  int passed = 0;
  int total = RunVectorTests(dir, &passed);
  if (total < 0) {
    printf("vectors: none found under %s (pending)\n", dir);
  } else {
    printf("vectors: %d/%d passed\n", passed, total);
  }
  return (unit_failures == 0 && (total < 0 || passed == total)) ? 0 : 1;
}
