// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Minimal test harness (no exceptions, no dependencies).

#ifndef SHIPSIDE_TESTS_TEST_H_
#define SHIPSIDE_TESTS_TEST_H_

#include <stdio.h>

namespace shipside_test {

int& Failures();
int& Checks();

}  // namespace shipside_test

#define CHECK(cond)                                                    \
  do {                                                                 \
    ++shipside_test::Checks();                                         \
    if (!(cond)) {                                                     \
      ++shipside_test::Failures();                                     \
      fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, \
              #cond);                                                  \
    }                                                                  \
  } while (0)

// Unit test entry point (unit_tests.cc).
void RunUnitTests();
// End-to-end bundle tests (bundle_tests.cc).
void RunBundleTests();
// Vector runner (vector_tests.cc); returns the number of vectors run.
int RunVectorTests(const char* dir, int* passed);

#endif  // SHIPSIDE_TESTS_TEST_H_
