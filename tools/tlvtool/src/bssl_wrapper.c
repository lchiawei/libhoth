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

#include "tools/tlvtool/src/bssl_wrapper.h"

#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/sha2.h>

_Static_assert(sizeof(int32_t) == 4u, "int32_t must be 4 bytes");
_Static_assert((int32_t)TLVTOOL_BSSL_ERR == -1, "TLVTOOL_BSSL_ERR mismatch");
_Static_assert((int32_t)TLVTOOL_BSSL_INVALID == 0,
               "TLVTOOL_BSSL_INVALID mismatch");
_Static_assert((int32_t)TLVTOOL_BSSL_OK == 1, "TLVTOOL_BSSL_OK mismatch");
_Static_assert((int32_t)TLVTOOL_BSSL_HASH_SHA2_256 == 1,
               "TLVTOOL_BSSL_HASH_SHA2_256 mismatch");
_Static_assert((int32_t)TLVTOOL_BSSL_HASH_SHA2_384 == 2,
               "TLVTOOL_BSSL_HASH_SHA2_384 mismatch");
_Static_assert((int32_t)TLVTOOL_BSSL_HASH_SHA2_512 == 3,
               "TLVTOOL_BSSL_HASH_SHA2_512 mismatch");
_Static_assert((int32_t)TLVTOOL_BSSL_HASH_SHA3_256 == 4,
               "TLVTOOL_BSSL_HASH_SHA3_256 mismatch");
_Static_assert((int32_t)TLVTOOL_BSSL_HASH_SHA3_384 == 5,
               "TLVTOOL_BSSL_HASH_SHA3_384 mismatch");
_Static_assert((int32_t)TLVTOOL_BSSL_HASH_SHA3_512 == 6,
               "TLVTOOL_BSSL_HASH_SHA3_512 mismatch");
_Static_assert(SHA256_DIGEST_LENGTH == TLVTOOL_BSSL_SHA256_BYTES,
               "SHA256_DIGEST_LENGTH mismatch");
_Static_assert(SHA384_DIGEST_LENGTH == TLVTOOL_BSSL_SHA384_BYTES,
               "SHA384_DIGEST_LENGTH mismatch");
_Static_assert(SHA512_DIGEST_LENGTH == TLVTOOL_BSSL_SHA512_BYTES,
               "SHA512_DIGEST_LENGTH mismatch");

static const EVP_MD* select_evp_md(int32_t alg) {
  switch (alg) {
    case TLVTOOL_BSSL_HASH_SHA2_256:
      return EVP_sha256();
    case TLVTOOL_BSSL_HASH_SHA2_384:
      return EVP_sha384();
    case TLVTOOL_BSSL_HASH_SHA2_512:
      return EVP_sha512();
    case TLVTOOL_BSSL_HASH_SHA3_256:
      return EVP_sha3_256();
    case TLVTOOL_BSSL_HASH_SHA3_384:
      return EVP_sha3_384();
    case TLVTOOL_BSSL_HASH_SHA3_512:
      return EVP_sha3_512();
    default:
      return NULL;
  }
}

int32_t tlvtool_bssl_hash_slices(int32_t alg, const uint8_t* const* slices,
                                 const size_t* lens, size_t num_slices,
                                 uint8_t* out_digest, size_t out_len) {
  const EVP_MD* md = select_evp_md(alg);
  if (md == NULL) {
    if (out_digest != NULL && out_len > 0u) {
      OPENSSL_cleanse(out_digest, out_len);
    }
    return TLVTOOL_BSSL_INVALID;
  }
  if (out_digest == NULL || out_len != EVP_MD_size(md)) {
    if (out_digest != NULL && out_len > 0u) {
      OPENSSL_cleanse(out_digest, out_len);
    }
    return TLVTOOL_BSSL_ERR;
  }
  if (num_slices > 0u && (slices == NULL || lens == NULL)) {
    OPENSSL_cleanse(out_digest, out_len);
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  EVP_MD_CTX ctx;
  EVP_MD_CTX_init(&ctx);
  unsigned int written = 0u;
  int32_t status = TLVTOOL_BSSL_ERR;

  if (!EVP_DigestInit_ex(&ctx, md, NULL)) {
    goto cleanup;
  }
  for (size_t i = 0u; i < num_slices; ++i) {
    if (lens[i] == 0u) {
      continue;
    }
    if (slices[i] == NULL) {
      goto cleanup;
    }
    if (!EVP_DigestUpdate(&ctx, slices[i], lens[i])) {
      goto cleanup;
    }
  }
  if (!EVP_DigestFinal_ex(&ctx, out_digest, &written)) {
    goto cleanup;
  }
  if ((size_t)written == out_len) {
    status = TLVTOOL_BSSL_OK;
  }

cleanup:
  EVP_MD_CTX_cleanse(&ctx);
  if (status != TLVTOOL_BSSL_OK) {
    OPENSSL_cleanse(out_digest, out_len);
  }
  ERR_pop_to_mark();
  return status;
}
