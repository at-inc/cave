// Copyright The Shipside Authors.
// SPDX-License-Identifier: Apache-2.0
//
// Release statement schema (FORMAT.md §6), exposed for tests. Parsing a
// statement says nothing about who signed it: production code gets
// statements only from VerifyBundle.

#ifndef SHIPSIDE_SRC_STATEMENT_H_
#define SHIPSIDE_SRC_STATEMENT_H_

#include <stdint.h>

#include <vector>

#include "json.h"
#include "shipside/verify.h"

namespace shipside {
namespace internal {

// Checks |doc| against the closed §6 schema; fills |s| and the canonical
// bytes of `custom`. False means E_SCHEMA.
bool CheckStatement(JsonValue doc, Statement* s, std::vector<uint8_t>* custom);

}  // namespace internal
}  // namespace shipside

#endif  // SHIPSIDE_SRC_STATEMENT_H_
