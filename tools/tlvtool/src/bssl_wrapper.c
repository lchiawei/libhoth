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

#include <openssl/bn.h>
#include <openssl/bytestring.h>
#include <openssl/digest.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/mldsa.h>
#include <openssl/nid.h>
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
_Static_assert(TLVTOOL_BSSL_P256_PUBLIC_KEY_BYTES ==
                   2u * TLVTOOL_BSSL_P256_SCALAR_BYTES,
               "P256_PUBLIC_KEY_BYTES mismatch");
_Static_assert(TLVTOOL_BSSL_P256_SIGNATURE_BYTES ==
                   2u * TLVTOOL_BSSL_P256_SCALAR_BYTES,
               "P256_SIGNATURE_BYTES mismatch");
_Static_assert(TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES ==
                   2u * TLVTOOL_BSSL_P384_SCALAR_BYTES,
               "P384_PUBLIC_KEY_BYTES mismatch");
_Static_assert(TLVTOOL_BSSL_P384_SIGNATURE_BYTES ==
                   2u * TLVTOOL_BSSL_P384_SCALAR_BYTES,
               "P384_SIGNATURE_BYTES mismatch");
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

static int ec_scalar_in_range(const BIGNUM* scalar, const BIGNUM* order) {
  return scalar != NULL && order != NULL && !BN_is_negative(scalar) &&
         !BN_is_zero(scalar) && BN_cmp(scalar, order) < 0;
}

// Parses uncompressed big-endian `X || Y` (`2 * coord_len` bytes) into an
// on-curve, non-infinity `EC_POINT` on `group`. Writes TLVTOOL_BSSL_OK on
// success, TLVTOOL_BSSL_INVALID if the coordinates are not a valid curve
// point, or TLVTOOL_BSSL_ERR on allocation or argument failure.
static EC_POINT* ec_point_from_xy_be(const EC_GROUP* group,
                                     const uint8_t* pub_xy_be, size_t coord_len,
                                     int32_t* out_status) {
  if (coord_len == 0u || coord_len > TLVTOOL_BSSL_P384_SCALAR_BYTES) {
    *out_status = TLVTOOL_BSSL_ERR;
    return NULL;
  }
  const size_t pub_len = 2u * coord_len;
  uint8_t uncompressed[1u + TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES];
  uncompressed[0] = 0x04u;
  memcpy(uncompressed + 1u, pub_xy_be, pub_len);

  EC_POINT* pt = EC_POINT_new(group);
  if (pt == NULL) {
    *out_status = TLVTOOL_BSSL_ERR;
    return NULL;
  }
  if (!EC_POINT_oct2point(group, pt, uncompressed, 1u + pub_len, NULL) ||
      EC_POINT_is_at_infinity(group, pt) ||
      EC_POINT_is_on_curve(group, pt, NULL) != 1) {
    EC_POINT_free(pt);
    *out_status = TLVTOOL_BSSL_INVALID;
    return NULL;
  }
  *out_status = TLVTOOL_BSSL_OK;
  return pt;
}

// Constructs a validated P-384 EC_KEY (with both private scalar and derived
// public point set) from a 48-byte big-endian private scalar in [1, n - 1].
// Writes TLVTOOL_BSSL_OK on success, TLVTOOL_BSSL_INVALID if the scalar is out
// of range, or TLVTOOL_BSSL_ERR on allocation / BoringSSL API failure.
static EC_KEY* p384_key_from_private_be(
    const uint8_t priv_be[TLVTOOL_BSSL_P384_SCALAR_BYTES],
    int32_t* out_status) {
  *out_status = TLVTOOL_BSSL_ERR;
  EC_KEY* key = EC_KEY_new_by_curve_name(NID_secp384r1);
  BIGNUM* priv_bn = NULL;
  EC_POINT* pub_pt = NULL;

  if (key == NULL) {
    goto cleanup;
  }
  const EC_GROUP* group = EC_KEY_get0_group(key);
  if (group == NULL) {
    goto cleanup;
  }
  const BIGNUM* order = EC_GROUP_get0_order(group);
  if (order == NULL) {
    goto cleanup;
  }

  priv_bn = BN_bin2bn(priv_be, TLVTOOL_BSSL_P384_SCALAR_BYTES, NULL);
  if (priv_bn == NULL) {
    goto cleanup;
  }
  if (!ec_scalar_in_range(priv_bn, order)) {
    *out_status = TLVTOOL_BSSL_INVALID;
    goto cleanup;
  }
  if (!EC_KEY_set_private_key(key, priv_bn)) {
    goto cleanup;
  }

  pub_pt = EC_POINT_new(group);
  if (pub_pt == NULL) {
    goto cleanup;
  }
  if (!EC_POINT_mul(group, pub_pt, priv_bn, NULL, NULL, NULL)) {
    goto cleanup;
  }
  if (!EC_KEY_set_public_key(key, pub_pt)) {
    goto cleanup;
  }
  if (!EC_KEY_check_key(key)) {
    goto cleanup;
  }
  *out_status = TLVTOOL_BSSL_OK;

cleanup:
  EC_POINT_free(pub_pt);
  BN_clear_free(priv_bn);
  if (*out_status != TLVTOOL_BSSL_OK) {
    EC_KEY_free(key);
    return NULL;
  }
  return key;
}

static int p384_export_public_xy_be(
    const EC_KEY* key,
    uint8_t out_pub_xy_be[TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES]) {
  const EC_GROUP* group = EC_KEY_get0_group(key);
  const EC_POINT* pub_pt = EC_KEY_get0_public_key(key);
  BIGNUM* x = BN_new();
  BIGNUM* y = BN_new();
  int ok = 0;

  if (group == NULL || pub_pt == NULL || x == NULL || y == NULL) {
    goto cleanup;
  }
  if (!EC_POINT_get_affine_coordinates_GFp(group, pub_pt, x, y, NULL)) {
    goto cleanup;
  }
  ok =
      BN_bn2bin_padded(out_pub_xy_be, TLVTOOL_BSSL_P384_SCALAR_BYTES, x) == 1 &&
      BN_bn2bin_padded(out_pub_xy_be + TLVTOOL_BSSL_P384_SCALAR_BYTES,
                       TLVTOOL_BSSL_P384_SCALAR_BYTES, y) == 1;

cleanup:
  BN_free(x);
  BN_free(y);
  return ok;
}

int32_t tlvtool_bssl_p384_public_from_private(
    const uint8_t priv_be[TLVTOOL_BSSL_P384_SCALAR_BYTES],
    uint8_t out_pub_xy_be[TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES]) {
  if (out_pub_xy_be == NULL) {
    return TLVTOOL_BSSL_ERR;
  }
  if (priv_be == NULL) {
    OPENSSL_cleanse(out_pub_xy_be, TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES);
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  int32_t status = TLVTOOL_BSSL_ERR;
  EC_KEY* key = p384_key_from_private_be(priv_be, &status);
  if (key != NULL) {
    status = p384_export_public_xy_be(key, out_pub_xy_be) ? TLVTOOL_BSSL_OK
                                                          : TLVTOOL_BSSL_ERR;
    EC_KEY_free(key);
  }
  if (status != TLVTOOL_BSSL_OK) {
    OPENSSL_cleanse(out_pub_xy_be, TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES);
  }
  ERR_pop_to_mark();
  return status;
}

int32_t tlvtool_bssl_p384_sign_p1363(
    const uint8_t priv_be[TLVTOOL_BSSL_P384_SCALAR_BYTES],
    const uint8_t digest[TLVTOOL_BSSL_SHA384_BYTES],
    uint8_t out_sig_rs_be[TLVTOOL_BSSL_P384_SIGNATURE_BYTES],
    uint8_t out_pub_xy_be[TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES]) {
  if (priv_be == NULL || digest == NULL || out_sig_rs_be == NULL ||
      out_pub_xy_be == NULL) {
    if (out_sig_rs_be != NULL) {
      OPENSSL_cleanse(out_sig_rs_be, TLVTOOL_BSSL_P384_SIGNATURE_BYTES);
    }
    if (out_pub_xy_be != NULL) {
      OPENSSL_cleanse(out_pub_xy_be, TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES);
    }
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  int32_t status = TLVTOOL_BSSL_ERR;
  EC_KEY* key = p384_key_from_private_be(priv_be, &status);
  size_t sig_len = 0u;

  if (key == NULL) {
    goto cleanup;
  }
  status = TLVTOOL_BSSL_ERR;
  // Sign before writing `out_pub_xy_be` so a C caller aliasing `digest` with
  // `out_pub_xy_be` cannot clobber the digest before signing reads it.
  if (!ECDSA_sign_p1363(digest, TLVTOOL_BSSL_SHA384_BYTES, out_sig_rs_be,
                        &sig_len, TLVTOOL_BSSL_P384_SIGNATURE_BYTES, key)) {
    goto cleanup;
  }
  if (sig_len != TLVTOOL_BSSL_P384_SIGNATURE_BYTES) {
    goto cleanup;
  }
  if (p384_export_public_xy_be(key, out_pub_xy_be)) {
    status = TLVTOOL_BSSL_OK;
  }

cleanup:
  EC_KEY_free(key);
  if (status != TLVTOOL_BSSL_OK) {
    OPENSSL_cleanse(out_sig_rs_be, TLVTOOL_BSSL_P384_SIGNATURE_BYTES);
    OPENSSL_cleanse(out_pub_xy_be, TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES);
  }
  ERR_pop_to_mark();
  return status;
}

static int32_t bssl_ec_verify_p1363(int nid, size_t coord_len,
                                    const uint8_t* pub_xy_be,
                                    const uint8_t* digest, size_t digest_len,
                                    const uint8_t* sig_rs_be) {
  if (pub_xy_be == NULL || digest == NULL || sig_rs_be == NULL ||
      coord_len == 0u || coord_len > TLVTOOL_BSSL_P384_SCALAR_BYTES ||
      digest_len == 0u) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  EC_KEY* key = EC_KEY_new_by_curve_name(nid);
  EC_POINT* pub_pt = NULL;
  BIGNUM* r = NULL;
  BIGNUM* s = NULL;
  int32_t status = TLVTOOL_BSSL_INVALID;

  if (key == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  const EC_GROUP* group = EC_KEY_get0_group(key);
  if (group == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  const BIGNUM* order = EC_GROUP_get0_order(group);
  if (order == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  r = BN_bin2bn(sig_rs_be, coord_len, NULL);
  s = BN_bin2bn(sig_rs_be + coord_len, coord_len, NULL);
  if (r == NULL || s == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  if (!ec_scalar_in_range(r, order) || !ec_scalar_in_range(s, order)) {
    goto cleanup;
  }
  pub_pt = ec_point_from_xy_be(group, pub_xy_be, coord_len, &status);
  if (pub_pt == NULL) {
    goto cleanup;
  }
  status = TLVTOOL_BSSL_INVALID;
  if (!EC_KEY_set_public_key(key, pub_pt)) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  if (!EC_KEY_check_key(key)) {
    goto cleanup;
  }
  if (ECDSA_verify_p1363(digest, digest_len, sig_rs_be, 2u * coord_len, key) ==
      1) {
    status = TLVTOOL_BSSL_OK;
  }

cleanup:
  BN_free(r);
  BN_free(s);
  EC_POINT_free(pub_pt);
  EC_KEY_free(key);
  ERR_pop_to_mark();
  return status;
}

int32_t tlvtool_bssl_p256_verify_p1363(
    const uint8_t pub_xy_be[TLVTOOL_BSSL_P256_PUBLIC_KEY_BYTES],
    const uint8_t digest[TLVTOOL_BSSL_SHA256_BYTES],
    const uint8_t sig_rs_be[TLVTOOL_BSSL_P256_SIGNATURE_BYTES]) {
  return bssl_ec_verify_p1363(NID_X9_62_prime256v1,
                              TLVTOOL_BSSL_P256_SCALAR_BYTES, pub_xy_be, digest,
                              TLVTOOL_BSSL_SHA256_BYTES, sig_rs_be);
}

int32_t tlvtool_bssl_p384_verify_p1363(
    const uint8_t pub_xy_be[TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES],
    const uint8_t digest[TLVTOOL_BSSL_SHA384_BYTES],
    const uint8_t sig_rs_be[TLVTOOL_BSSL_P384_SIGNATURE_BYTES]) {
  return bssl_ec_verify_p1363(NID_secp384r1, TLVTOOL_BSSL_P384_SCALAR_BYTES,
                              pub_xy_be, digest, TLVTOOL_BSSL_SHA384_BYTES,
                              sig_rs_be);
}

int32_t tlvtool_bssl_p384_validate_public_key(
    const uint8_t pub_xy_be[TLVTOOL_BSSL_P384_PUBLIC_KEY_BYTES]) {
  if (pub_xy_be == NULL) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp384r1);
  EC_POINT* pub_pt = NULL;
  int32_t status = TLVTOOL_BSSL_ERR;

  if (group == NULL) {
    goto cleanup;
  }
  pub_pt = ec_point_from_xy_be(group, pub_xy_be, TLVTOOL_BSSL_P384_SCALAR_BYTES,
                               &status);

cleanup:
  EC_POINT_free(pub_pt);
  EC_GROUP_free(group);
  ERR_pop_to_mark();
  return status;
}

int32_t tlvtool_bssl_p384_validate_sig_scalars(
    const uint8_t sig_rs_be[TLVTOOL_BSSL_P384_SIGNATURE_BYTES]) {
  if (sig_rs_be == NULL) {
    return TLVTOOL_BSSL_ERR;
  }

  ERR_set_mark();
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp384r1);
  BIGNUM* r = NULL;
  BIGNUM* s = NULL;
  int32_t status = TLVTOOL_BSSL_INVALID;

  if (group == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  const BIGNUM* order = EC_GROUP_get0_order(group);
  if (order == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  r = BN_bin2bn(sig_rs_be, TLVTOOL_BSSL_P384_SCALAR_BYTES, NULL);
  s = BN_bin2bn(sig_rs_be + TLVTOOL_BSSL_P384_SCALAR_BYTES,
                TLVTOOL_BSSL_P384_SCALAR_BYTES, NULL);
  if (r == NULL || s == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  if (ec_scalar_in_range(r, order) && ec_scalar_in_range(s, order)) {
    status = TLVTOOL_BSSL_OK;
  }

cleanup:
  BN_free(r);
  BN_free(s);
  EC_GROUP_free(group);
  ERR_pop_to_mark();
  return status;
}

static int extract_p384_private_scalar(
    const EC_KEY* ec, uint8_t out_priv_be[TLVTOOL_BSSL_P384_SCALAR_BYTES]) {
  if (ec == NULL) {
    return 0;
  }
  const EC_GROUP* group = EC_KEY_get0_group(ec);
  if (group == NULL || EC_GROUP_get_curve_name(group) != NID_secp384r1) {
    return 0;
  }
  const BIGNUM* order = EC_GROUP_get0_order(group);
  const BIGNUM* priv = EC_KEY_get0_private_key(ec);
  if (!ec_scalar_in_range(priv, order)) {
    return 0;
  }
  // If an embedded public key is present, require that it matches `priv * G`
  // and lies on the curve.
  if (EC_KEY_get0_public_key(ec) != NULL && EC_KEY_check_key(ec) != 1) {
    return 0;
  }
  return BN_bn2bin_padded(out_priv_be, TLVTOOL_BSSL_P384_SCALAR_BYTES, priv) ==
         1;
}

int32_t tlvtool_bssl_p384_parse_private_key_der(
    const uint8_t* der, size_t der_len,
    uint8_t out_priv_be[TLVTOOL_BSSL_P384_SCALAR_BYTES]) {
  if (out_priv_be == NULL) {
    return TLVTOOL_BSSL_ERR;
  }
  if (der == NULL) {
    OPENSSL_cleanse(out_priv_be, TLVTOOL_BSSL_P384_SCALAR_BYTES);
    return TLVTOOL_BSSL_ERR;
  }
  if (der_len == 0u) {
    OPENSSL_cleanse(out_priv_be, TLVTOOL_BSSL_P384_SCALAR_BYTES);
    return TLVTOOL_BSSL_INVALID;
  }

  ERR_set_mark();
  EC_KEY* ec = NULL;
  EVP_PKEY* pkey = NULL;
  int32_t status = TLVTOOL_BSSL_INVALID;

  // 1. Try RFC 5915 SEC1 ECPrivateKey (group == NULL requires curve OID).
  CBS cbs;
  CBS_init(&cbs, der, der_len);
  ec = EC_KEY_parse_private_key(&cbs, NULL);
  if (ec != NULL && CBS_len(&cbs) == 0u &&
      extract_p384_private_scalar(ec, out_priv_be)) {
    status = TLVTOOL_BSSL_OK;
    goto cleanup;
  }

  // 2. Try RFC 5208 PKCS#8 PrivateKeyInfo, restricted strictly to P-384.
  const EVP_PKEY_ALG* algs[1] = {EVP_pkey_ec_p384()};
  pkey = EVP_PKEY_from_private_key_info(der, der_len, algs, 1u);
  if (pkey != NULL &&
      extract_p384_private_scalar(EVP_PKEY_get0_EC_KEY(pkey), out_priv_be)) {
    status = TLVTOOL_BSSL_OK;
  }

cleanup:
  EC_KEY_free(ec);
  EVP_PKEY_free(pkey);
  if (status != TLVTOOL_BSSL_OK) {
    OPENSSL_cleanse(out_priv_be, TLVTOOL_BSSL_P384_SCALAR_BYTES);
  }
  ERR_pop_to_mark();
  return status;
}

int32_t tlvtool_bssl_p384_parse_sig_der(
    const uint8_t* der, size_t der_len,
    uint8_t out_sig_rs_be[TLVTOOL_BSSL_P384_SIGNATURE_BYTES]) {
  if (out_sig_rs_be == NULL) {
    return TLVTOOL_BSSL_ERR;
  }
  if (der == NULL) {
    OPENSSL_cleanse(out_sig_rs_be, TLVTOOL_BSSL_P384_SIGNATURE_BYTES);
    return TLVTOOL_BSSL_ERR;
  }
  if (der_len == 0u) {
    OPENSSL_cleanse(out_sig_rs_be, TLVTOOL_BSSL_P384_SIGNATURE_BYTES);
    return TLVTOOL_BSSL_INVALID;
  }

  ERR_set_mark();
  EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp384r1);
  ECDSA_SIG* sig = NULL;
  int32_t status = TLVTOOL_BSSL_INVALID;

  if (group == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }
  const BIGNUM* order = EC_GROUP_get0_order(group);
  if (order == NULL) {
    status = TLVTOOL_BSSL_ERR;
    goto cleanup;
  }

  CBS cbs;
  CBS_init(&cbs, der, der_len);
  sig = ECDSA_SIG_parse(&cbs);
  if (sig != NULL && CBS_len(&cbs) == 0u) {
    const BIGNUM* r = ECDSA_SIG_get0_r(sig);
    const BIGNUM* s = ECDSA_SIG_get0_s(sig);
    if (ec_scalar_in_range(r, order) && ec_scalar_in_range(s, order)) {
      if (BN_bn2bin_padded(out_sig_rs_be, TLVTOOL_BSSL_P384_SCALAR_BYTES, r) ==
              1 &&
          BN_bn2bin_padded(out_sig_rs_be + TLVTOOL_BSSL_P384_SCALAR_BYTES,
                           TLVTOOL_BSSL_P384_SCALAR_BYTES, s) == 1) {
        status = TLVTOOL_BSSL_OK;
      } else {
        status = TLVTOOL_BSSL_ERR;
      }
    }
  }

cleanup:
  ECDSA_SIG_free(sig);
  EC_GROUP_free(group);
  if (status != TLVTOOL_BSSL_OK) {
    OPENSSL_cleanse(out_sig_rs_be, TLVTOOL_BSSL_P384_SIGNATURE_BYTES);
  }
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
