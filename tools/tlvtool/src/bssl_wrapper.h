// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef TOOLS_TLVTOOL_SRC_BSSL_WRAPPER_H_
#define TOOLS_TLVTOOL_SRC_BSSL_WRAPPER_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Fixed wire sizes for digest primitives.
// LINT.IfChange(bssl_wire_sizes)
#define TLVTOOL_BSSL_SHA256_BYTES 32u
#define TLVTOOL_BSSL_SHA384_BYTES 48u
#define TLVTOOL_BSSL_SHA512_BYTES 64u
// LINT.ThenChange(//tools/tlvtool/src/crypto.rs)

// Hash algorithm discriminants passed as explicit `int32_t` values to
// `tlvtool_bssl_hash_slices`.
// LINT.IfChange(bssl_hash_algs)
enum tlvtool_bssl_hash_alg {
  TLVTOOL_BSSL_HASH_SHA2_256 = 1,
  TLVTOOL_BSSL_HASH_SHA2_384 = 2,
  TLVTOOL_BSSL_HASH_SHA2_512 = 3,
  TLVTOOL_BSSL_HASH_SHA3_256 = 4,
  TLVTOOL_BSSL_HASH_SHA3_384 = 5,
  TLVTOOL_BSSL_HASH_SHA3_512 = 6,
};
// LINT.ThenChange(//tools/tlvtool/src/bssl.rs)

// Status codes returned as explicit `int32_t` values by `tlvtool_bssl_*`
// functions. Functions distinguish internal backend errors
// (TLVTOOL_BSSL_ERR = -1, e.g. null pointers, allocation failure, or
// BoringSSL API failure) from invalid signatures or rejected inputs
// (TLVTOOL_BSSL_INVALID = 0) and success (TLVTOOL_BSSL_OK = 1).
// All functions with `out_*` buffers cleanse non-NULL outputs on any error.
// LINT.IfChange(bssl_status)
enum tlvtool_bssl_status {
  TLVTOOL_BSSL_ERR = -1,
  TLVTOOL_BSSL_INVALID = 0,
  TLVTOOL_BSSL_OK = 1,
};
// LINT.ThenChange(//tools/tlvtool/src/bssl.rs)

// Computes the digest of `num_slices` concatenated byte buffers using the
// specified `alg` (`TLVTOOL_BSSL_HASH_*`), writing exactly `out_len` bytes to
// `out_digest`.
// Output buffer must not alias any input slice.
int32_t tlvtool_bssl_hash_slices(int32_t alg, const uint8_t* const* slices,
                                 const size_t* lens, size_t num_slices,
                                 uint8_t* out_digest, size_t out_len);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // TOOLS_TLVTOOL_SRC_BSSL_WRAPPER_H_
