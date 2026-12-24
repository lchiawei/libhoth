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

#include <openssl/bytestring.h>
#include <openssl/digest.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/mldsa.h>
#include <openssl/sha2.h>
#include <stdlib.h>
#include <string.h>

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

_Static_assert(MLDSA_SEED_BYTES == TLVTOOL_BSSL_MLDSA44_SEED_BYTES,
               "MLDSA_SEED_BYTES mismatch");
_Static_assert(MLDSA44_PUBLIC_KEY_BYTES ==
                   TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES,
               "MLDSA44_PUBLIC_KEY_BYTES mismatch");
_Static_assert(MLDSA44_SIGNATURE_BYTES == TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES,
               "MLDSA44_SIGNATURE_BYTES mismatch");
_Static_assert(MLDSA_MU_BYTES == TLVTOOL_BSSL_MLDSA44_MU_BYTES,
               "MLDSA_MU_BYTES mismatch");
_Static_assert(SHA256_DIGEST_LENGTH == TLVTOOL_BSSL_SHA256_BYTES,
               "SHA256_DIGEST_LENGTH mismatch");
_Static_assert(SHA384_DIGEST_LENGTH == TLVTOOL_BSSL_SHA384_BYTES,
               "SHA384_DIGEST_LENGTH mismatch");
_Static_assert(SHA512_DIGEST_LENGTH == TLVTOOL_BSSL_SHA512_BYTES,
               "SHA512_DIGEST_LENGTH mismatch");

static const uint8_t kEmptyByte = 0u;

static int parse_mldsa44_public_key(
    const uint8_t pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES],
    struct MLDSA44_public_key* out_pub) {
  CBS cbs;
  CBS_init(&cbs, pk, TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES);
  return MLDSA44_parse_public_key(out_pub, &cbs) == 1 && CBS_len(&cbs) == 0u;
}

static int marshal_mldsa44_public_key(
    const struct MLDSA44_public_key* pub,
    uint8_t out_pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES]) {
  CBB cbb;
  size_t out_len = 0u;
  if (!CBB_init_fixed(&cbb, out_pk, TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES)) {
    return 0;
  }
  int ok = MLDSA44_marshal_public_key(&cbb, pub) == 1 &&
           CBB_finish(&cbb, NULL, &out_len) == 1 &&
           out_len == TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES;
  CBB_cleanup(&cbb);
  return ok;
}

static int mldsa44_keypair_from_seed(
    const uint8_t seed[TLVTOOL_BSSL_MLDSA44_SEED_BYTES],
    struct MLDSA44_private_key* out_priv, struct MLDSA44_public_key* out_pub) {
  if (!MLDSA44_private_key_from_seed(out_priv, seed,
                                     TLVTOOL_BSSL_MLDSA44_SEED_BYTES)) {
    return 0;
  }
  if (out_pub != NULL && !MLDSA44_public_from_private(out_pub, out_priv)) {
    return 0;
  }
  return 1;
}

int32_t tlvtool_bssl_mldsa44_pub_from_seed(
    const uint8_t seed[TLVTOOL_BSSL_MLDSA44_SEED_BYTES],
    uint8_t out_pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES]) {
  if (out_pk == NULL) {
    return TLVTOOL_BSSL_ERR;
  }
  if (seed == NULL) {
    OPENSSL_cleanse(out_pk, TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES);
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_private_key* priv = calloc(1u, sizeof(*priv));
  struct MLDSA44_public_key* pub = calloc(1u, sizeof(*pub));
  int32_t status = TLVTOOL_BSSL_ERR;

  if (priv == NULL || pub == NULL) {
    goto cleanup;
  }
  if (!mldsa44_keypair_from_seed(seed, priv, pub)) {
    goto cleanup;
  }
  if (marshal_mldsa44_public_key(pub, out_pk)) {
    status = TLVTOOL_BSSL_OK;
  }

cleanup:
  if (priv != NULL) {
    OPENSSL_cleanse(priv, sizeof(*priv));
    free(priv);
  }
  free(pub);
  if (status != TLVTOOL_BSSL_OK) {
    OPENSSL_cleanse(out_pk, TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES);
  }
  ERR_pop_to_mark();
  return status;
}

int32_t tlvtool_bssl_mldsa44_compute_mu(
    const uint8_t pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES], const uint8_t* msg,
    size_t msg_len, uint8_t out_mu[TLVTOOL_BSSL_MLDSA44_MU_BYTES]) {
  if (out_mu == NULL) {
    return TLVTOOL_BSSL_ERR;
  }
  if (pk == NULL || (msg_len > 0u && msg == NULL)) {
    OPENSSL_cleanse(out_mu, TLVTOOL_BSSL_MLDSA44_MU_BYTES);
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_public_key* pub = calloc(1u, sizeof(*pub));
  struct MLDSA44_prehash state;
  memset(&state, 0, sizeof(state));
  int32_t status = TLVTOOL_BSSL_ERR;

  if (pub == NULL) {
    goto cleanup;
  }
  if (!parse_mldsa44_public_key(pk, pub)) {
    status = TLVTOOL_BSSL_INVALID;
    goto cleanup;
  }
  if (!MLDSA44_prehash_init(&state, pub, NULL, 0u)) {
    goto cleanup;
  }
  if (msg_len > 0u) {
    MLDSA44_prehash_update(&state, msg, msg_len);
  }
  MLDSA44_prehash_finalize(out_mu, &state);
  status = TLVTOOL_BSSL_OK;

cleanup:
  OPENSSL_cleanse(&state, sizeof(state));
  free(pub);
  if (status != TLVTOOL_BSSL_OK) {
    OPENSSL_cleanse(out_mu, TLVTOOL_BSSL_MLDSA44_MU_BYTES);
  }
  ERR_pop_to_mark();
  return status;
}

int32_t tlvtool_bssl_mldsa44_sign_mu(
    const uint8_t seed[TLVTOOL_BSSL_MLDSA44_SEED_BYTES],
    const uint8_t mu[TLVTOOL_BSSL_MLDSA44_MU_BYTES],
    uint8_t out_sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES]) {
  if (out_sig == NULL) {
    return TLVTOOL_BSSL_ERR;
  }
  if (seed == NULL || mu == NULL) {
    OPENSSL_cleanse(out_sig, TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES);
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_private_key* priv = calloc(1u, sizeof(*priv));
  int32_t status = TLVTOOL_BSSL_ERR;

  if (priv == NULL) {
    goto cleanup;
  }
  if (!mldsa44_keypair_from_seed(seed, priv, NULL)) {
    goto cleanup;
  }
  if (MLDSA44_sign_message_representative(out_sig, priv, mu) == 1) {
    status = TLVTOOL_BSSL_OK;
  }

cleanup:
  if (priv != NULL) {
    OPENSSL_cleanse(priv, sizeof(*priv));
    free(priv);
  }
  if (status != TLVTOOL_BSSL_OK) {
    OPENSSL_cleanse(out_sig, TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES);
  }
  ERR_pop_to_mark();
  return status;
}

int32_t tlvtool_bssl_mldsa44_sign(
    const uint8_t seed[TLVTOOL_BSSL_MLDSA44_SEED_BYTES], const uint8_t* msg,
    size_t msg_len, uint8_t out_pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES],
    uint8_t out_sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES]) {
  if (seed == NULL || out_pk == NULL || out_sig == NULL ||
      (msg_len > 0u && msg == NULL)) {
    if (out_pk != NULL) {
      OPENSSL_cleanse(out_pk, TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES);
    }
    if (out_sig != NULL) {
      OPENSSL_cleanse(out_sig, TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES);
    }
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_private_key* priv = calloc(1u, sizeof(*priv));
  struct MLDSA44_public_key* pub = calloc(1u, sizeof(*pub));
  const uint8_t* safe_msg = (msg_len > 0u) ? msg : &kEmptyByte;
  int32_t status = TLVTOOL_BSSL_ERR;

  if (priv == NULL || pub == NULL) {
    goto cleanup;
  }
  if (!mldsa44_keypair_from_seed(seed, priv, pub)) {
    goto cleanup;
  }
  // Sign before writing `out_pk` so a C caller aliasing `msg == out_pk` cannot
  // overwrite the message before BoringSSL reads it.
  if (MLDSA44_sign(out_sig, priv, safe_msg, msg_len, NULL, 0u) != 1) {
    goto cleanup;
  }
  if (marshal_mldsa44_public_key(pub, out_pk)) {
    status = TLVTOOL_BSSL_OK;
  }

cleanup:
  if (priv != NULL) {
    OPENSSL_cleanse(priv, sizeof(*priv));
    free(priv);
  }
  free(pub);
  if (status != TLVTOOL_BSSL_OK) {
    OPENSSL_cleanse(out_pk, TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES);
    OPENSSL_cleanse(out_sig, TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES);
  }
  ERR_pop_to_mark();
  return status;
}

int32_t tlvtool_bssl_mldsa44_verify_mu(
    const uint8_t pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES],
    const uint8_t sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES],
    const uint8_t mu[TLVTOOL_BSSL_MLDSA44_MU_BYTES]) {
  if (pk == NULL || sig == NULL || mu == NULL) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_public_key* pub = calloc(1u, sizeof(*pub));
  int32_t status = TLVTOOL_BSSL_INVALID;

  if (pub == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  if (!parse_mldsa44_public_key(pk, pub)) {
    goto cleanup;
  }
  if (MLDSA44_verify_message_representative(
          pub, sig, TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES, mu) == 1) {
    status = TLVTOOL_BSSL_OK;
  }

cleanup:
  free(pub);
  ERR_pop_to_mark();
  return status;
}

int32_t tlvtool_bssl_mldsa44_verify(
    const uint8_t pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES],
    const uint8_t sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES], const uint8_t* msg,
    size_t msg_len) {
  if (pk == NULL || sig == NULL || (msg_len > 0u && msg == NULL)) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_public_key* pub = calloc(1u, sizeof(*pub));
  const uint8_t* safe_msg = (msg_len > 0u) ? msg : &kEmptyByte;
  int32_t status = TLVTOOL_BSSL_INVALID;

  if (pub == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  if (!parse_mldsa44_public_key(pk, pub)) {
    goto cleanup;
  }
  if (MLDSA44_verify(pub, sig, TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES, safe_msg,
                     msg_len, NULL, 0u) == 1) {
    status = TLVTOOL_BSSL_OK;
  }

cleanup:
  free(pub);
  ERR_pop_to_mark();
  return status;
}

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
