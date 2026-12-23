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
#include <openssl/err.h>
#include <openssl/mem.h>
#include <openssl/mldsa.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(MLDSA_SEED_BYTES == TLVTOOL_BSSL_MLDSA44_SEED_BYTES,
               "MLDSA_SEED_BYTES mismatch");
_Static_assert(MLDSA44_PUBLIC_KEY_BYTES ==
                   TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES,
               "MLDSA44_PUBLIC_KEY_BYTES mismatch");
_Static_assert(MLDSA44_SIGNATURE_BYTES == TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES,
               "MLDSA44_SIGNATURE_BYTES mismatch");
_Static_assert(MLDSA_MU_BYTES == TLVTOOL_BSSL_MLDSA44_MU_BYTES,
               "MLDSA_MU_BYTES mismatch");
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

tlvtool_bssl_status tlvtool_bssl_mldsa44_pub_from_seed(
    const uint8_t seed[TLVTOOL_BSSL_MLDSA44_SEED_BYTES],
    uint8_t out_pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES]) {
  if (seed == NULL || out_pk == NULL) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_private_key* priv = calloc(1u, sizeof(*priv));
  struct MLDSA44_public_key* pub = calloc(1u, sizeof(*pub));
  tlvtool_bssl_status status = TLVTOOL_BSSL_ERR;

  if (priv == NULL || pub == NULL) {
    goto cleanup;
  }
  if (!MLDSA44_private_key_from_seed(priv, seed,
                                     TLVTOOL_BSSL_MLDSA44_SEED_BYTES)) {
    goto cleanup;
  }
  if (!MLDSA44_public_from_private(pub, priv)) {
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

tlvtool_bssl_status tlvtool_bssl_mldsa44_compute_mu(
    const uint8_t pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES], const uint8_t* msg,
    size_t msg_len, uint8_t out_mu[TLVTOOL_BSSL_MLDSA44_MU_BYTES]) {
  if (pk == NULL || out_mu == NULL || (msg_len > 0u && msg == NULL)) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_public_key* pub = calloc(1u, sizeof(*pub));
  struct MLDSA44_prehash state;
  memset(&state, 0, sizeof(state));
  tlvtool_bssl_status status = TLVTOOL_BSSL_ERR;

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

tlvtool_bssl_status tlvtool_bssl_mldsa44_sign_mu(
    const uint8_t seed[TLVTOOL_BSSL_MLDSA44_SEED_BYTES],
    const uint8_t mu[TLVTOOL_BSSL_MLDSA44_MU_BYTES],
    uint8_t out_sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES]) {
  if (seed == NULL || mu == NULL || out_sig == NULL) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_private_key* priv = calloc(1u, sizeof(*priv));
  tlvtool_bssl_status status = TLVTOOL_BSSL_ERR;

  if (priv == NULL) {
    goto cleanup;
  }
  if (!MLDSA44_private_key_from_seed(priv, seed,
                                     TLVTOOL_BSSL_MLDSA44_SEED_BYTES)) {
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

tlvtool_bssl_status tlvtool_bssl_mldsa44_sign(
    const uint8_t seed[TLVTOOL_BSSL_MLDSA44_SEED_BYTES], const uint8_t* msg,
    size_t msg_len, uint8_t out_pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES],
    uint8_t out_sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES]) {
  if (seed == NULL || out_pk == NULL || out_sig == NULL ||
      (msg_len > 0u && msg == NULL)) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_private_key* priv = calloc(1u, sizeof(*priv));
  struct MLDSA44_public_key* pub = calloc(1u, sizeof(*pub));
  const uint8_t* safe_msg = (msg_len > 0u) ? msg : &kEmptyByte;
  tlvtool_bssl_status status = TLVTOOL_BSSL_ERR;

  if (priv == NULL || pub == NULL) {
    goto cleanup;
  }
  if (!MLDSA44_private_key_from_seed(priv, seed,
                                     TLVTOOL_BSSL_MLDSA44_SEED_BYTES)) {
    goto cleanup;
  }
  if (!MLDSA44_public_from_private(pub, priv)) {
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

tlvtool_bssl_status tlvtool_bssl_mldsa44_verify_mu(
    const uint8_t pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES],
    const uint8_t sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES],
    const uint8_t mu[TLVTOOL_BSSL_MLDSA44_MU_BYTES]) {
  if (pk == NULL || sig == NULL || mu == NULL) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_public_key* pub = calloc(1u, sizeof(*pub));
  tlvtool_bssl_status status = TLVTOOL_BSSL_INVALID;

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

tlvtool_bssl_status tlvtool_bssl_mldsa44_verify(
    const uint8_t pk[TLVTOOL_BSSL_MLDSA44_PUBLIC_KEY_BYTES],
    const uint8_t sig[TLVTOOL_BSSL_MLDSA44_SIGNATURE_BYTES], const uint8_t* msg,
    size_t msg_len) {
  if (pk == NULL || sig == NULL || (msg_len > 0u && msg == NULL)) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  struct MLDSA44_public_key* pub = calloc(1u, sizeof(*pub));
  const uint8_t* safe_msg = (msg_len > 0u) ? msg : &kEmptyByte;
  tlvtool_bssl_status status = TLVTOOL_BSSL_INVALID;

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
